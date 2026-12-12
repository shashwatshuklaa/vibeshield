import type {
  FindingCategory,
  FindingConfidence,
  FindingStatus,
  ScanFailureCode,
  ScanFindingSummary,
  ScanLifecycleStatus,
  ScannerStageSummary,
  ScanTriggerSource,
  Severity,
} from '@vibeshield/types';

export type OrganizationRole = 'OWNER' | 'ADMIN' | 'MEMBER' | 'VIEWER';

export interface AuthUser {
  id: string;
  email: string;
  displayName: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface LoginResponse {
  user: AuthUser;
  accessToken: string;
  expiresIn: number;
}

export interface RefreshResponse {
  accessToken: string;
  expiresIn: number;
}

export interface OrganizationSummary {
  id: string;
  name: string;
  slug: string;
  role: OrganizationRole;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface PublicProject {
  id: string;
  organizationId: string;
  name: string;
  slug: string;
  description: string | null;
  createdBy: string;
  archivedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PaginatedProjectsResponse {
  projects: PublicProject[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface ProjectRepositoryConnectionView {
  id: string;
  projectId: string;
  organizationId: string;
  ownerLogin: string;
  repoName: string;
  fullName: string;
  defaultBranch: string;
  isPrivate: boolean;
  repositoryAccessState: string;
  installationAvailability: string;
  lastSyncedAt: string | null;
}

export interface PublicScanRecord {
  id: string;
  organizationId: string;
  projectId: string;
  requestedRef: string;
  resolvedCommitSha: string | null;
  triggerSource: ScanTriggerSource;
  status: ScanLifecycleStatus;
  isActive: boolean;
  attemptCount: number;
  maxAttempts: number;
  scannerStages: ScannerStageSummary[];
  findingSummary: ScanFindingSummary | null;
  policySnapshot?: import('@vibeshield/types').ScanPolicySnapshot | null;
  failureCode: ScanFailureCode | null;
  failureMessage: string | null;
  queuedAt: string;
  startedAt: string | null;
  completedAt: string | null;
  failedAt: string | null;
  cancelledAt: string | null;
}

export interface PaginatedScansResponse {
  scans: PublicScanRecord[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface PublicVulnerabilityFinding {
  id: string;
  organizationId: string;
  projectId: string;
  fingerprint: string;
  scannerName: string;
  scannerVersion: string | null;
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  confidence: FindingConfidence | null;
  status: FindingStatus;
  branchKey: string;
  title: string;
  description: string;
  cweIds: string[];
  cveIds: string[];
  references: string[];
  location: {
    filePath: string;
    startLine: number | null;
    endLine: number | null;
    startColumn: number | null;
    endColumn: number | null;
  };
  evidence: {
    redactedExcerpt: string | null;
    digestSha256: string | null;
  };
  firstDetectedScanId: string;
  lastDetectedScanId: string;
  firstDetectedAt: string;
  lastDetectedAt: string;
  resolvedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PaginatedFindingsResponse {
  findings: PublicVulnerabilityFinding[];
  total: number;
  limit: number;
  offset: number;
}

export interface PublicScanFindingOccurrence {
  id: string;
  organizationId: string;
  projectId: string;
  scanId: string;
  findingId: string;
  attemptCount: number;
  fingerprint: string;
  scannerName: string;
  scannerVersion: string | null;
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  confidence: FindingConfidence | null;
  title: string;
  commitSha: string;
  location: {
    filePath: string;
    startLine: number | null;
    endLine: number | null;
    startColumn: number | null;
    endColumn: number | null;
  };
  evidence: {
    redactedExcerpt: string | null;
    digestSha256: string | null;
  };
  cweIds: string[];
  cveIds: string[];
  detectedAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface PaginatedScanOccurrencesResponse {
  occurrences: PublicScanFindingOccurrence[];
  total: number;
  limit: number;
  offset: number;
}

export interface GitHubInstallationView {
  id: string;
  organizationId: string;
  githubInstallationId: number;
  githubAppId: number;
  accountId: number;
  accountLogin: string;
  accountType: string;
  repositorySelection: 'all' | 'selected';
  grantedPermissions?: Record<string, string>;
  status: string;
  suspendedAt: string | null;
  revokedAt: string | null;
  lastSyncedAt: string | null;
}

export interface DiscoveredGitHubInstallation {
  githubInstallationId: number;
  accountLogin: string;
  accountType: string;
  repositorySelection: 'all' | 'selected';
  suspendedAt: string | null;
}

export interface PublicGitHubRepository {
  githubRepositoryId: number;
  name: string;
  fullName: string;
  ownerLogin: string;
  defaultBranch: string;
  isPrivate: boolean;
  isArchived: boolean;
  htmlUrl: string;
}

export interface PaginatedGitHubRepositoriesResponse {
  installationId: string;
  githubInstallationId: number;
  repositories: PublicGitHubRepository[];
  pagination: {
    page: number;
    perPage: number;
    total: number;
    totalPages: number;
    hasNextPage: boolean;
  };
}

export interface StartGitHubInstallationResponse {
  mode: 'install' | 'authorize';
  authorizeUrl: string;
  expiresAt: string;
}

export interface DiscoverUserInstallationsResponse {
  installations: DiscoveredGitHubInstallation[];
  linkState: string;
  expiresAt: string;
}

export interface CompleteGitHubInstallationResponse {
  status: 'CONNECTED' | 'APPROVAL_REQUESTED';
  installation: GitHubInstallationView | null;
  message?: string;
}

export type OrganizationRiskLevel = 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW' | 'CLEAN';

export interface OrganizationRecentScan {
  id: string;
  projectId: string;
  projectName: string;
  projectSlug: string;
  requestedRef: string;
  resolvedCommitSha: string | null;
  triggerSource: ScanTriggerSource;
  status: ScanLifecycleStatus;
  queuedAt: string;
  startedAt: string | null;
  completedAt: string | null;
  failedAt: string | null;
  cancelledAt: string | null;
  failureCode: ScanFailureCode | null;
  findingSummary: ScanFindingSummary | null;
}

export interface OrganizationProjectLatestScan {
  id: string;
  status: ScanLifecycleStatus;
  requestedRef: string;
  triggerSource: ScanTriggerSource;
  queuedAt: string;
  completedAt: string | null;
  failedAt: string | null;
  cancelledAt: string | null;
  failureCode: ScanFailureCode | null;
}

export interface OrganizationProjectPosture {
  projectId: string;
  name: string;
  slug: string;
  repositoryFullName: string | null;
  effectiveConnectionStatus: string | null;
  latestScan: OrganizationProjectLatestScan | null;
  isScanOutdated: boolean;
  openFindings: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

export interface OrganizationSecurityPosture {
  organizationId: string;
  generatedAt: string;
  limits: {
    maxProjectsEvaluated: number;
    recentScansLimit: number;
    outdatedScanThresholdDays: number;
    projectsTruncated: boolean;
  };
  summary: {
    totalActiveProjects: number;
    connectedRepositoriesCount: number;
    scannedProjectsCount: number;
    totalOpenFindings: number;
    criticalAndHighOpen: number;
    riskLevel: OrganizationRiskLevel;
  };
  openFindingsBySeverity: Record<Severity, number>;
  openFindingsByCategory: Record<FindingCategory, number>;
  scanHealth: {
    latestScan: OrganizationRecentScan | null;
    projectsWithFailedLatestScan: number;
    projectsWithOutdatedScan: number;
    projectsWithNoScans: number;
  };
  projects: OrganizationProjectPosture[];
  recentScans: OrganizationRecentScan[];
}

export type AiConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW';
export type RemediationSuggestionStatus = 'PENDING_REVIEW' | 'APPROVED' | 'REJECTED';

export interface PublicVulnerabilityAnalysis {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  requestedByUserId: string;
  provider: string;
  model: string;
  plainLanguageExplanation: string;
  whyItMatters: string;
  impactAndAttackScenario: string;
  rootCause: string;
  affectedLocation: string | null;
  recommendedSteps: string[];
  validationSteps: string[];
  confidence: AiConfidenceLevel;
  confidenceExplanation: string;
  missingEvidence: string[];
  confirmedFacts: string[];
  aiHypotheses: string[];
  evidenceReferences: string[];
  redactionApplied: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface StructuredPatchFileChange {
  filePath: string;
  operation: 'MODIFY';
  expectedBaseSha256: string | null;
  originalSnippet: string;
  proposedSnippet: string;
  unifiedDiff: string;
  explanation: string;
}

export interface StructuredRemediationPatch {
  version: number;
  generatedAt: string;
  baseRef: string | null;
  files: StructuredPatchFileChange[];
}

export interface PatchPreviewResult {
  suggestion: PublicRemediationSuggestion;
  applicationCapability: {
    supported: boolean;
    mode: 'GITHUB_BRANCH' | 'ISOLATED_WORKSPACE' | 'UNAVAILABLE';
    reason: string;
  };
  validation: {
    patchStructureValid: boolean;
    baseHashPresent: boolean;
    errors: string[];
    warnings: string[];
    performedChecks: string[];
    notPerformedChecks: string[];
  };
}

export interface PublicAiAuditLogEntry {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  actorUserId: string;
  action: string;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface GitHubRemediationCapability {
  connected: boolean;
  writeSupported: boolean;
  grantedPermissions: Record<string, string>;
  repositoryFullName: string | null;
  defaultBranch: string | null;
  installationRecordId: string | null;
  reason: string;
}

export interface PublicRemediationPullRequest {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  suggestionId: string;
  approvedPatchVersion: number;
  repositoryFullName: string;
  baseBranch: string;
  remediationBranch: string;
  baseCommitSha: string | null;
  commitSha: string | null;
  pullRequestNumber: number | null;
  pullRequestUrl: string | null;
  pullRequestState: 'OPEN' | 'CLOSED' | 'MERGED' | null;
  status: 'BRANCH_CREATED' | 'COMMIT_CREATED' | 'PR_OPENED' | 'FAILED';
  failureCode: string | null;
  failureMessage: string | null;
  initiatedByUserId: string;
  createdAt: string;
  updatedAt: string;
}

export interface UpgradeInstallationPermissionsResponse {
  upgradeUrl: string;
  requestedPermissions: Record<string, string>;
  reason: string;
}

export interface OrganizationMemberView {
  membershipId: string;
  userId: string;
  email: string;
  displayName: string;
  role: OrganizationRole;
  status: 'ACTIVE' | 'INVITED' | 'SUSPENDED';
  createdAt: string;
}

export interface PaginatedMembersResponse {
  members: OrganizationMemberView[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export type InvitationStatus = 'PENDING' | 'ACCEPTED' | 'REVOKED' | 'EXPIRED';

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

export interface PaginatedInvitationsResponse {
  invitations: PublicOrganizationInvitation[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface InvitationDeliveryResult {
  delivered: boolean;
  mode: 'configured' | 'not_configured';
  reason?: string;
}

export interface InspectedInvitationView {
  organizationName: string;
  organizationSlug: string;
  role: OrganizationRole;
  invitedEmailMasked: string;
  status: InvitationStatus;
  expiresAt: string;
}

export interface PublicOrganizationAuditLog {
  id: string;
  organizationId: string;
  actorUserId: string;
  action: string;
  targetUserId: string | null;
  targetInvitationId: string | null;
  previousRole: OrganizationRole | null;
  newRole: OrganizationRole | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export function canManageMembers(role: OrganizationRole | null | undefined): boolean {
  return role === 'OWNER' || role === 'ADMIN';
}

export interface PublicRemediationSuggestion {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  analysisId: string | null;
  requestedByUserId: string;
  provider: string;
  model: string;
  status: RemediationSuggestionStatus;
  patchVersion: number;
  approvedPatchVersion: number | null;
  structuredPatch: StructuredRemediationPatch | null;
  title: string;
  explanation: string;
  proposedChanges: string | null;
  affectedFiles: string[];
  validationInstructions: string[];
  evidenceReferences: string[];
  missingEvidence: string[];
  confidence: AiConfidenceLevel;
  confidenceExplanation: string;
  reviewedByUserId: string | null;
  reviewedAt: string | null;
  reviewNote: string | null;
  createdAt: string;
  updatedAt: string;
}

export function canTriageFindings(role: OrganizationRole | null | undefined): boolean {
  return role === 'OWNER' || role === 'ADMIN' || role === 'MEMBER';
}

export function canTriggerScans(role: OrganizationRole | null | undefined): boolean {
  return role === 'OWNER' || role === 'ADMIN' || role === 'MEMBER';
}

export function canManageProjects(role: OrganizationRole | null | undefined): boolean {
  return role === 'OWNER' || role === 'ADMIN' || role === 'MEMBER';
}

export function canArchiveProjects(role: OrganizationRole | null | undefined): boolean {
  return role === 'OWNER' || role === 'ADMIN';
}

export function canManageGitHubIntegrations(role: OrganizationRole | null | undefined): boolean {
  return role === 'OWNER' || role === 'ADMIN';
}

export function canManagePolicies(role: OrganizationRole | null | undefined): boolean {
  return role === 'OWNER' || role === 'ADMIN';
}

export type {
  NotificationCategory,
  NotificationDeliveryLogView,
  NotificationDeliveryStatus,
  NotificationEventType,
  NotificationPreferenceView,
  NotificationPriority,
  PublicNotificationRecord,
  PublicNotificationWebhookView,
  GeneratedReportView,
  ReportFormat,
  ReportType,
  ReportTypeDescriptor,
  PublicCiScanMetadataView,
  PublicCiTokenView,
  SecurityGateOutcome,
  SecurityGateResult,
} from '@vibeshield/types';

export interface PaginatedReportHistoryResponse {
  reports: import('@vibeshield/types').GeneratedReportView[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface PaginatedNotificationsResponse {
  notifications: import('@vibeshield/types').PublicNotificationRecord[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export type {
  EffectiveSecurityPolicy,
  OrganizationSecurityPolicyView,
  PolicyAuditLogView,
  PolicyEnforcementMode,
  PolicyEvaluationResult,
  PolicyFailureHandlingMode,
  PolicyMandatoryRestrictions,
  PolicyScannerName,
  ProjectPolicyOverrideView,
  ProjectScanScheduleView,
  ScanScheduleFrequency,
} from '@vibeshield/types';

export interface ProjectEffectivePolicyBundle {
  organizationPolicy: import('@vibeshield/types').OrganizationSecurityPolicyView;
  projectOverride: import('@vibeshield/types').ProjectPolicyOverrideView;
  effectivePolicy: import('@vibeshield/types').EffectiveSecurityPolicy;
}
