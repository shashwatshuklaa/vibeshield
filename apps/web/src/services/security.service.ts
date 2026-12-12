import type {
  FindingCategory,
  FindingStatus,
  ScanLifecycleStatus,
  ScanTriggerSource,
  Severity,
} from '@vibeshield/types';
import { apiRequest } from '@/lib/api-client';
import type {
  CompleteGitHubInstallationResponse,
  DiscoverUserInstallationsResponse,
  GitHubInstallationView,
  GitHubRemediationCapability,
  InspectedInvitationView,
  InvitationDeliveryResult,
  InvitationStatus,
  OrganizationMemberView,
  OrganizationRole,
  OrganizationSecurityPolicyView,
  OrganizationSecurityPosture,
  OrganizationSummary,
  PaginatedNotificationsResponse,
  PaginatedReportHistoryResponse,
  PatchPreviewResult,
  PaginatedFindingsResponse,
  PaginatedGitHubRepositoriesResponse,
  PaginatedInvitationsResponse,
  PaginatedMembersResponse,
  PaginatedProjectsResponse,
  PaginatedScanOccurrencesResponse,
  PaginatedScansResponse,
  PolicyAuditLogView,
  PolicyEnforcementMode,
  PolicyFailureHandlingMode,
  PolicyMandatoryRestrictions,
  PolicyScannerName,
  ProjectEffectivePolicyBundle,
  ProjectRepositoryConnectionView,
  ProjectScanScheduleView,
  NotificationCategory,
  NotificationDeliveryLogView,
  NotificationEventType,
  NotificationPreferenceView,
  PublicNotificationRecord,
  PublicNotificationWebhookView,
  GeneratedReportView,
  ReportFormat,
  ReportType,
  ReportTypeDescriptor,
  PublicCiScanMetadataView,
  PublicCiTokenView,
  ScanScheduleFrequency,
  PublicAiAuditLogEntry,
  PublicOrganizationAuditLog,
  PublicOrganizationInvitation,
  PublicProject,
  PublicRemediationPullRequest,
  PublicRemediationSuggestion,
  PublicScanRecord,
  PublicVulnerabilityAnalysis,
  PublicVulnerabilityFinding,
  StartGitHubInstallationResponse,
  UpgradeInstallationPermissionsResponse,
} from '@/types/api';

export async function listOrganizations(): Promise<OrganizationSummary[]> {
  const res = await apiRequest<{ organizations: OrganizationSummary[] }>('/organizations');
  return res.organizations;
}

export async function getOrganizationSecurityPosture(
  organizationId: string
): Promise<OrganizationSecurityPosture> {
  const res = await apiRequest<{ posture: OrganizationSecurityPosture }>(
    `/organizations/${organizationId}/security-posture`
  );
  return res.posture;
}

export async function listProjects(
  organizationId: string,
  params: {
    page?: number;
    limit?: number;
    search?: string;
    archived?: 'false' | 'true' | 'all';
  } = {}
): Promise<PaginatedProjectsResponse> {
  const qs = new URLSearchParams();
  if (params.page !== undefined) qs.set('page', String(params.page));
  if (params.limit !== undefined) qs.set('limit', String(params.limit));
  if (params.search) qs.set('search', params.search);
  if (params.archived) qs.set('archived', params.archived);
  const query = qs.toString();
  return await apiRequest<PaginatedProjectsResponse>(
    `/organizations/${organizationId}/projects${query ? `?${query}` : ''}`
  );
}

export async function getProject(
  organizationId: string,
  projectId: string
): Promise<PublicProject> {
  const res = await apiRequest<{ project: PublicProject }>(
    `/organizations/${organizationId}/projects/${projectId}`
  );
  return res.project;
}

export async function createProject(
  organizationId: string,
  input: { name: string; slug: string; description?: string | null }
): Promise<PublicProject> {
  const res = await apiRequest<{ project: PublicProject }>(
    `/organizations/${organizationId}/projects`,
    {
      method: 'POST',
      body: input,
    }
  );
  return res.project;
}

export async function updateProject(
  organizationId: string,
  projectId: string,
  input: { name?: string; slug?: string; description?: string | null }
): Promise<PublicProject> {
  const res = await apiRequest<{ project: PublicProject }>(
    `/organizations/${organizationId}/projects/${projectId}`,
    {
      method: 'PATCH',
      body: input,
    }
  );
  return res.project;
}

export async function archiveProject(
  organizationId: string,
  projectId: string
): Promise<PublicProject> {
  const res = await apiRequest<{ project: PublicProject }>(
    `/organizations/${organizationId}/projects/${projectId}/archive`,
    { method: 'POST' }
  );
  return res.project;
}

export async function restoreProject(
  organizationId: string,
  projectId: string
): Promise<PublicProject> {
  const res = await apiRequest<{ project: PublicProject }>(
    `/organizations/${organizationId}/projects/${projectId}/restore`,
    { method: 'POST' }
  );
  return res.project;
}

export async function getProjectRepository(
  organizationId: string,
  projectId: string
): Promise<ProjectRepositoryConnectionView | null> {
  const res = await apiRequest<{ connection: ProjectRepositoryConnectionView | null }>(
    `/organizations/${organizationId}/projects/${projectId}/github`
  );
  return res.connection ?? null;
}

export async function connectProjectRepository(
  organizationId: string,
  projectId: string,
  input: { installationRecordId: string; githubRepositoryId: number }
): Promise<ProjectRepositoryConnectionView> {
  const res = await apiRequest<{ connection: ProjectRepositoryConnectionView }>(
    `/organizations/${organizationId}/projects/${projectId}/github`,
    {
      method: 'POST',
      body: input,
    }
  );
  return res.connection;
}

export async function syncProjectRepository(
  organizationId: string,
  projectId: string
): Promise<ProjectRepositoryConnectionView> {
  const res = await apiRequest<{ connection: ProjectRepositoryConnectionView }>(
    `/organizations/${organizationId}/projects/${projectId}/github/sync`,
    { method: 'POST' }
  );
  return res.connection;
}

export async function disconnectProjectRepository(
  organizationId: string,
  projectId: string
): Promise<ProjectRepositoryConnectionView> {
  const res = await apiRequest<{ connection: ProjectRepositoryConnectionView }>(
    `/organizations/${organizationId}/projects/${projectId}/github`,
    { method: 'DELETE' }
  );
  return res.connection;
}

export interface ListScansFilters {
  page?: number;
  limit?: number;
  status?: ScanLifecycleStatus;
  triggerSource?: ScanTriggerSource;
}

export async function listScans(
  organizationId: string,
  projectId: string,
  params: ListScansFilters = {}
): Promise<PaginatedScansResponse> {
  const qs = new URLSearchParams();
  if (params.page !== undefined) qs.set('page', String(params.page));
  if (params.limit !== undefined) qs.set('limit', String(params.limit));
  if (params.status) qs.set('status', params.status);
  if (params.triggerSource) qs.set('triggerSource', params.triggerSource);
  const query = qs.toString();
  return await apiRequest<PaginatedScansResponse>(
    `/organizations/${organizationId}/projects/${projectId}/scans${query ? `?${query}` : ''}`
  );
}

export async function getScan(
  organizationId: string,
  projectId: string,
  scanId: string
): Promise<PublicScanRecord> {
  const res = await apiRequest<{ scan: PublicScanRecord }>(
    `/organizations/${organizationId}/projects/${projectId}/scans/${scanId}`
  );
  return res.scan;
}

export async function triggerScan(
  organizationId: string,
  projectId: string,
  requestedRef: string
): Promise<PublicScanRecord> {
  const res = await apiRequest<{ scan: PublicScanRecord }>(
    `/organizations/${organizationId}/projects/${projectId}/scans`,
    {
      method: 'POST',
      body: { requestedRef },
    }
  );
  return res.scan;
}

export async function cancelScan(
  organizationId: string,
  projectId: string,
  scanId: string
): Promise<PublicScanRecord> {
  const res = await apiRequest<{ scan: PublicScanRecord }>(
    `/organizations/${organizationId}/projects/${projectId}/scans/${scanId}/cancel`,
    { method: 'POST' }
  );
  return res.scan;
}

export interface ListFindingsFilters {
  status?: FindingStatus;
  severity?: Severity;
  category?: FindingCategory;
  branch?: string;
  scannerName?: string;
  limit?: number;
  offset?: number;
}

export async function listProjectFindings(
  organizationId: string,
  projectId: string,
  filters: ListFindingsFilters = {}
): Promise<PaginatedFindingsResponse> {
  const qs = new URLSearchParams();
  if (filters.status) qs.set('status', filters.status);
  if (filters.severity) qs.set('severity', filters.severity);
  if (filters.category) qs.set('category', filters.category);
  if (filters.branch) qs.set('branch', filters.branch);
  if (filters.scannerName) qs.set('scannerName', filters.scannerName);
  if (filters.limit !== undefined) qs.set('limit', String(filters.limit));
  if (filters.offset !== undefined) qs.set('offset', String(filters.offset));
  const query = qs.toString();
  return await apiRequest<PaginatedFindingsResponse>(
    `/organizations/${organizationId}/projects/${projectId}/findings${query ? `?${query}` : ''}`
  );
}

export async function getFinding(
  organizationId: string,
  projectId: string,
  findingId: string
): Promise<PublicVulnerabilityFinding> {
  const res = await apiRequest<{ finding: PublicVulnerabilityFinding }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}`
  );
  return res.finding;
}

export async function updateFindingStatus(
  organizationId: string,
  projectId: string,
  findingId: string,
  status: FindingStatus
): Promise<PublicVulnerabilityFinding> {
  const res = await apiRequest<{ finding: PublicVulnerabilityFinding }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/status`,
    {
      method: 'PATCH',
      body: { status },
    }
  );
  return res.finding;
}

export async function listScanOccurrences(
  organizationId: string,
  projectId: string,
  scanId: string,
  params: { severity?: Severity; category?: FindingCategory; limit?: number; offset?: number } = {}
): Promise<PaginatedScanOccurrencesResponse> {
  const qs = new URLSearchParams();
  if (params.severity) qs.set('severity', params.severity);
  if (params.category) qs.set('category', params.category);
  if (params.limit !== undefined) qs.set('limit', String(params.limit));
  if (params.offset !== undefined) qs.set('offset', String(params.offset));
  const query = qs.toString();
  return await apiRequest<PaginatedScanOccurrencesResponse>(
    `/organizations/${organizationId}/projects/${projectId}/scans/${scanId}/findings${query ? `?${query}` : ''}`
  );
}

export async function listGitHubInstallations(
  organizationId: string
): Promise<GitHubInstallationView[]> {
  const res = await apiRequest<{ installations: GitHubInstallationView[] }>(
    `/organizations/${organizationId}/github/installations`
  );
  return res.installations ?? [];
}

export async function startGitHubInstallation(
  organizationId: string,
  mode: 'install' | 'authorize' = 'install'
): Promise<StartGitHubInstallationResponse> {
  return await apiRequest<StartGitHubInstallationResponse>(
    `/organizations/${organizationId}/github/installations/start`,
    {
      method: 'POST',
      body: { mode },
    }
  );
}

export async function discoverUserGitHubInstallations(
  organizationId: string,
  input: { state: string; code: string }
): Promise<DiscoverUserInstallationsResponse> {
  return await apiRequest<DiscoverUserInstallationsResponse>(
    `/organizations/${organizationId}/github/installations/authorize-list`,
    {
      method: 'POST',
      body: input,
    }
  );
}

export async function completeGitHubInstallation(
  organizationId: string,
  input: {
    state: string;
    code?: string;
    installationId?: number;
    setupAction?: 'install' | 'update' | 'request';
    error?: string;
    errorDescription?: string;
  }
): Promise<CompleteGitHubInstallationResponse> {
  return await apiRequest<CompleteGitHubInstallationResponse>(
    `/organizations/${organizationId}/github/installations/complete`,
    {
      method: 'POST',
      body: input,
    }
  );
}

export async function listGitHubRepositories(
  organizationId: string,
  params: { installationRecordId?: string; page?: number; perPage?: number } = {}
): Promise<PaginatedGitHubRepositoriesResponse> {
  const qs = new URLSearchParams();
  if (params.installationRecordId) qs.set('installationRecordId', params.installationRecordId);
  if (params.page !== undefined) qs.set('page', String(params.page));
  if (params.perPage !== undefined) qs.set('perPage', String(params.perPage));
  const query = qs.toString();
  return await apiRequest<PaginatedGitHubRepositoriesResponse>(
    `/organizations/${organizationId}/github/repositories${query ? `?${query}` : ''}`
  );
}

export async function getLatestFindingAnalysis(
  organizationId: string,
  projectId: string,
  findingId: string
): Promise<PublicVulnerabilityAnalysis | null> {
  const res = await apiRequest<{ analysis: PublicVulnerabilityAnalysis | null }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/analysis/latest`
  );
  return res.analysis ?? null;
}

export async function analyzeFindingWithAi(
  organizationId: string,
  projectId: string,
  findingId: string,
  additionalContext?: string
): Promise<PublicVulnerabilityAnalysis> {
  const res = await apiRequest<{ analysis: PublicVulnerabilityAnalysis }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/analysis`,
    {
      method: 'POST',
      body: additionalContext ? { additionalContext } : {},
    }
  );
  return res.analysis;
}

export async function listFindingSuggestions(
  organizationId: string,
  projectId: string,
  findingId: string
): Promise<PublicRemediationSuggestion[]> {
  const res = await apiRequest<{ suggestions: PublicRemediationSuggestion[] }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/suggestions`
  );
  return res.suggestions;
}

export async function generateFindingSuggestion(
  organizationId: string,
  projectId: string,
  findingId: string,
  input: { analysisId?: string; additionalContext?: string } = {}
): Promise<PublicRemediationSuggestion> {
  const res = await apiRequest<{ suggestion: PublicRemediationSuggestion }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/suggestions`,
    {
      method: 'POST',
      body: input,
    }
  );
  return res.suggestion;
}

export async function decideFindingSuggestion(
  organizationId: string,
  projectId: string,
  findingId: string,
  suggestionId: string,
  input: { decision: 'APPROVED' | 'REJECTED'; patchVersion: number; note?: string }
): Promise<PublicRemediationSuggestion> {
  const res = await apiRequest<{ suggestion: PublicRemediationSuggestion }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/suggestions/${suggestionId}/decision`,
    {
      method: 'POST',
      body: input,
    }
  );
  return res.suggestion;
}

export async function previewFindingSuggestionPatch(
  organizationId: string,
  projectId: string,
  findingId: string,
  suggestionId: string
): Promise<PatchPreviewResult> {
  const res = await apiRequest<{ preview: PatchPreviewResult }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/suggestions/${suggestionId}/preview`
  );
  return res.preview;
}

export async function listFindingAiAuditEvents(
  organizationId: string,
  projectId: string,
  findingId: string
): Promise<PublicAiAuditLogEntry[]> {
  const res = await apiRequest<{ events: PublicAiAuditLogEntry[] }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/audit`
  );
  return res.events;
}

export async function getFindingGitHubCapability(
  organizationId: string,
  projectId: string,
  findingId: string
): Promise<GitHubRemediationCapability> {
  const res = await apiRequest<{ capability: GitHubRemediationCapability }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/github-capability`
  );
  return res.capability;
}

export async function listFindingPullRequests(
  organizationId: string,
  projectId: string,
  findingId: string
): Promise<PublicRemediationPullRequest[]> {
  const res = await apiRequest<{ pullRequests: PublicRemediationPullRequest[] }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/pull-requests`
  );
  return res.pullRequests;
}

export async function createFindingRemediationPr(
  organizationId: string,
  projectId: string,
  findingId: string,
  suggestionId: string,
  input: { patchVersion: number; baseBranch?: string }
): Promise<{ pullRequest: PublicRemediationPullRequest; created: boolean }> {
  return await apiRequest<{ pullRequest: PublicRemediationPullRequest; created: boolean }>(
    `/organizations/${organizationId}/projects/${projectId}/findings/${findingId}/ai/suggestions/${suggestionId}/create-pr`,
    {
      method: 'POST',
      body: input,
    }
  );
}

export async function upgradeGitHubInstallationPermissions(
  organizationId: string,
  installationRecordId: string
): Promise<UpgradeInstallationPermissionsResponse> {
  return await apiRequest<UpgradeInstallationPermissionsResponse>(
    `/organizations/${organizationId}/github/installations/${installationRecordId}/upgrade-permissions`,
    { method: 'POST', body: {} }
  );
}

export async function syncGitHubInstallationPermissions(
  organizationId: string,
  installationRecordId: string
): Promise<{ grantedPermissions: Record<string, string>; writeSupported: boolean }> {
  return await apiRequest<{ grantedPermissions: Record<string, string>; writeSupported: boolean }>(
    `/organizations/${organizationId}/github/installations/${installationRecordId}/sync-permissions`,
    { method: 'POST', body: {} }
  );
}

export async function listOrganizationMembers(
  organizationId: string,
  params: { page?: number; limit?: number; search?: string } = {}
): Promise<PaginatedMembersResponse> {
  const qs = new URLSearchParams();
  qs.set('page', String(params.page ?? 1));
  qs.set('limit', String(params.limit ?? 25));
  if (params.search?.trim()) qs.set('search', params.search.trim());
  return await apiRequest<PaginatedMembersResponse>(
    `/organizations/${organizationId}/members?${qs.toString()}`
  );
}

export async function updateOrganizationMemberRole(
  organizationId: string,
  membershipId: string,
  role: OrganizationRole
): Promise<OrganizationMemberView> {
  const res = await apiRequest<{ member: OrganizationMemberView }>(
    `/organizations/${organizationId}/members/${membershipId}`,
    { method: 'PATCH', body: { role } }
  );
  return res.member;
}

export async function removeOrganizationMember(
  organizationId: string,
  membershipId: string
): Promise<void> {
  await apiRequest<{ message: string }>(
    `/organizations/${organizationId}/members/${membershipId}`,
    { method: 'DELETE' }
  );
}

export async function leaveOrganization(organizationId: string): Promise<void> {
  await apiRequest<{ message: string }>(`/organizations/${organizationId}/leave`, {
    method: 'POST',
    body: {},
  });
}

export async function createOrganizationInvitation(
  organizationId: string,
  input: { email: string; role: OrganizationRole }
): Promise<{
  invitation: PublicOrganizationInvitation;
  delivery: InvitationDeliveryResult;
  oneTimeInviteToken?: string;
}> {
  return await apiRequest(`/organizations/${organizationId}/invitations`, {
    method: 'POST',
    body: input,
  });
}

export async function listOrganizationInvitations(
  organizationId: string,
  params: { status?: InvitationStatus; page?: number; limit?: number } = {}
): Promise<PaginatedInvitationsResponse> {
  const qs = new URLSearchParams();
  if (params.status) qs.set('status', params.status);
  if (params.page !== undefined) qs.set('page', String(params.page));
  if (params.limit !== undefined) qs.set('limit', String(params.limit));
  const query = qs.toString();
  return await apiRequest<PaginatedInvitationsResponse>(
    `/organizations/${organizationId}/invitations${query ? `?${query}` : ''}`
  );
}

export async function resendOrganizationInvitation(
  organizationId: string,
  invitationId: string
): Promise<{
  invitation: PublicOrganizationInvitation;
  delivery: InvitationDeliveryResult;
  oneTimeInviteToken?: string;
}> {
  return await apiRequest(`/organizations/${organizationId}/invitations/${invitationId}/resend`, {
    method: 'POST',
    body: {},
  });
}

export async function revokeOrganizationInvitation(
  organizationId: string,
  invitationId: string
): Promise<PublicOrganizationInvitation> {
  const res = await apiRequest<{ invitation: PublicOrganizationInvitation }>(
    `/organizations/${organizationId}/invitations/${invitationId}/revoke`,
    { method: 'POST', body: {} }
  );
  return res.invitation;
}

export async function inspectOrganizationInvitation(
  token: string
): Promise<InspectedInvitationView> {
  const res = await apiRequest<{ invitation: InspectedInvitationView }>(
    '/organizations/invitations/inspect',
    { method: 'POST', body: { token } }
  );
  return res.invitation;
}

export async function acceptOrganizationInvitation(
  token: string
): Promise<{ organizationId: string; membershipId: string; role: OrganizationRole }> {
  const res = await apiRequest<{
    membership: { organizationId: string; membershipId: string; role: OrganizationRole };
  }>('/organizations/invitations/accept', { method: 'POST', body: { token } });
  return res.membership;
}

export async function listOrganizationAuditLogs(
  organizationId: string
): Promise<PublicOrganizationAuditLog[]> {
  const res = await apiRequest<{ events: PublicOrganizationAuditLog[] }>(
    `/organizations/${organizationId}/audit-logs`
  );
  return res.events;
}

export async function getOrganizationSecurityPolicy(
  organizationId: string
): Promise<OrganizationSecurityPolicyView> {
  const res = await apiRequest<{ policy: OrganizationSecurityPolicyView }>(
    `/organizations/${organizationId}/policies`
  );
  return res.policy;
}

export async function updateOrganizationSecurityPolicy(
  organizationId: string,
  input: {
    scanners: {
      enabled: Record<PolicyScannerName, boolean>;
      required: Record<PolicyScannerName, boolean>;
    };
    severity: {
      minimumAlertSeverity: Severity;
      blockingSeverity: Severity | null;
      thresholds: {
        CRITICAL: number | null;
        HIGH: number | null;
        MEDIUM: number | null;
        LOW: number | null;
      };
    };
    scan: {
      allowedTriggerSources: ScanTriggerSource[];
      defaultBranchOnly: boolean;
      maxScansPerHour: number | null;
      maxConcurrentScans: number | null;
      failureHandling: PolicyFailureHandlingMode;
      staleScanThresholdDays: number;
    };
    enforcementMode: PolicyEnforcementMode;
    mandatoryRestrictions: PolicyMandatoryRestrictions;
  }
): Promise<OrganizationSecurityPolicyView> {
  const res = await apiRequest<{ policy: OrganizationSecurityPolicyView }>(
    `/organizations/${organizationId}/policies`,
    { method: 'PUT', body: input }
  );
  return res.policy;
}

export async function listPolicyAuditLogs(
  organizationId: string,
  projectId?: string
): Promise<PolicyAuditLogView[]> {
  const qs = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';
  const res = await apiRequest<{ events: PolicyAuditLogView[] }>(
    `/organizations/${organizationId}/policies/history${qs}`
  );
  return res.events;
}

export async function getProjectEffectivePolicy(
  organizationId: string,
  projectId: string
): Promise<ProjectEffectivePolicyBundle> {
  return await apiRequest<ProjectEffectivePolicyBundle>(
    `/organizations/${organizationId}/projects/${projectId}/policy`
  );
}

export async function updateProjectPolicyOverride(
  organizationId: string,
  projectId: string,
  input: {
    scanners?: { enabled?: Partial<Record<PolicyScannerName, boolean>> };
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
  }
): Promise<ProjectEffectivePolicyBundle> {
  return await apiRequest<ProjectEffectivePolicyBundle>(
    `/organizations/${organizationId}/projects/${projectId}/policy`,
    { method: 'PUT', body: input }
  );
}

export async function getProjectScanSchedule(
  organizationId: string,
  projectId: string
): Promise<ProjectScanScheduleView> {
  const res = await apiRequest<{ schedule: ProjectScanScheduleView }>(
    `/organizations/${organizationId}/projects/${projectId}/schedule`
  );
  return res.schedule;
}

export async function updateProjectScanSchedule(
  organizationId: string,
  projectId: string,
  input: {
    enabled: boolean;
    frequency: ScanScheduleFrequency;
    dayOfWeek: number | null;
    timeOfDay: string;
    timezone: string;
    branch: string | null;
  }
): Promise<ProjectScanScheduleView> {
  const res = await apiRequest<{ schedule: ProjectScanScheduleView }>(
    `/organizations/${organizationId}/projects/${projectId}/schedule`,
    { method: 'PUT', body: input }
  );
  return res.schedule;
}

export async function listNotifications(
  organizationId: string,
  params: {
    page?: number;
    limit?: number;
    eventType?: NotificationEventType;
    severity?: Severity;
    unreadOnly?: boolean;
  } = {}
): Promise<PaginatedNotificationsResponse> {
  const qs = new URLSearchParams();
  qs.set('page', String(params.page ?? 1));
  qs.set('limit', String(params.limit ?? 15));
  if (params.eventType) qs.set('eventType', params.eventType);
  if (params.severity) qs.set('severity', params.severity);
  if (params.unreadOnly) qs.set('unreadOnly', 'true');
  return await apiRequest<PaginatedNotificationsResponse>(
    `/organizations/${organizationId}/notifications?${qs.toString()}`
  );
}

export async function getUnreadNotificationCount(organizationId: string): Promise<number> {
  const res = await apiRequest<{ unreadCount: number }>(
    `/organizations/${organizationId}/notifications/unread-count`
  );
  return res.unreadCount;
}

export async function markNotificationRead(
  organizationId: string,
  notificationId: string
): Promise<PublicNotificationRecord> {
  const res = await apiRequest<{ notification: PublicNotificationRecord }>(
    `/organizations/${organizationId}/notifications/${notificationId}/read`,
    { method: 'POST', body: {} }
  );
  return res.notification;
}

export async function markAllNotificationsRead(organizationId: string): Promise<number> {
  const res = await apiRequest<{ updatedCount: number }>(
    `/organizations/${organizationId}/notifications/read-all`,
    { method: 'POST', body: {} }
  );
  return res.updatedCount;
}

export async function getNotificationPreferences(
  organizationId: string
): Promise<NotificationPreferenceView> {
  const res = await apiRequest<{ preferences: NotificationPreferenceView }>(
    `/organizations/${organizationId}/notifications/preferences`
  );
  return res.preferences;
}

export async function updateNotificationPreferences(
  organizationId: string,
  input: {
    enabledCategories: Record<NotificationCategory, boolean>;
    minimumSeverity: Severity;
    inAppEnabled: boolean;
    emailEnabled: boolean;
    webhookRoutingEnabled: boolean;
  }
): Promise<NotificationPreferenceView> {
  const res = await apiRequest<{ preferences: NotificationPreferenceView }>(
    `/organizations/${organizationId}/notifications/preferences`,
    { method: 'PUT', body: input }
  );
  return res.preferences;
}

export async function listNotificationWebhooks(
  organizationId: string
): Promise<PublicNotificationWebhookView[]> {
  const res = await apiRequest<{ webhooks: PublicNotificationWebhookView[] }>(
    `/organizations/${organizationId}/notifications/webhooks`
  );
  return res.webhooks;
}

export async function createNotificationWebhook(
  organizationId: string,
  input: {
    name: string;
    url: string;
    eventTypes: NotificationEventType[];
    minimumSeverity: Severity;
    enabled: boolean;
  }
): Promise<{ webhook: PublicNotificationWebhookView; oneTimeSigningSecret: string }> {
  return await apiRequest<{
    webhook: PublicNotificationWebhookView;
    oneTimeSigningSecret: string;
  }>(`/organizations/${organizationId}/notifications/webhooks`, {
    method: 'POST',
    body: input,
  });
}

export async function updateNotificationWebhook(
  organizationId: string,
  webhookId: string,
  input: {
    name?: string;
    url?: string;
    eventTypes?: NotificationEventType[];
    minimumSeverity?: Severity;
    enabled?: boolean;
  }
): Promise<PublicNotificationWebhookView> {
  const res = await apiRequest<{ webhook: PublicNotificationWebhookView }>(
    `/organizations/${organizationId}/notifications/webhooks/${webhookId}`,
    { method: 'PATCH', body: input }
  );
  return res.webhook;
}

export async function listNotificationWebhookDeliveries(
  organizationId: string
): Promise<NotificationDeliveryLogView[]> {
  const res = await apiRequest<{ deliveries: NotificationDeliveryLogView[] }>(
    `/organizations/${organizationId}/notifications/webhooks/deliveries`
  );
  return res.deliveries;
}

export async function listReportTypes(organizationId: string): Promise<ReportTypeDescriptor[]> {
  const res = await apiRequest<{ reportTypes: ReportTypeDescriptor[] }>(
    `/organizations/${organizationId}/reports/types`
  );
  return res.reportTypes;
}

export async function listReportHistory(
  organizationId: string,
  params: { page?: number; limit?: number; reportType?: ReportType } = {}
): Promise<PaginatedReportHistoryResponse> {
  const qs = new URLSearchParams();
  qs.set('page', String(params.page ?? 1));
  qs.set('limit', String(params.limit ?? 20));
  if (params.reportType) qs.set('reportType', params.reportType);
  return await apiRequest<PaginatedReportHistoryResponse>(
    `/organizations/${organizationId}/reports/history?${qs.toString()}`
  );
}

export async function generateSecurityReport(
  organizationId: string,
  input: {
    reportType: ReportType;
    format: ReportFormat;
    fromDate?: string;
    toDate?: string;
    projectId?: string;
    scanId?: string;
    branch?: string;
    severity?: Severity;
    scanner?: PolicyScannerName;
  }
): Promise<GeneratedReportView> {
  const res = await apiRequest<{ report: GeneratedReportView }>(
    `/organizations/${organizationId}/reports/generate`,
    { method: 'POST', body: input }
  );
  return res.report;
}

export async function downloadSecurityReport(
  organizationId: string,
  reportId: string,
  accessToken: string | null
): Promise<{ blob: Blob; filename: string }> {
  const headers: Record<string, string> = {};
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }
  const response = await fetch(
    `/api/v1/organizations/${organizationId}/reports/${reportId}/download`,
    {
      method: 'GET',
      credentials: 'include',
      headers,
    }
  );
  if (!response.ok) {
    throw new Error(`Failed to download report (HTTP ${response.status})`);
  }
  const disposition = response.headers.get('Content-Disposition') ?? '';
  const match = /filename="([^"]+)"/.exec(disposition);
  const filename = match?.[1] ?? `vibeshield-report-${reportId}`;
  const blob = await response.blob();
  return { blob, filename };
}

export async function listProjectCiTokens(
  organizationId: string,
  projectId: string
): Promise<PublicCiTokenView[]> {
  const res = await apiRequest<{ tokens: PublicCiTokenView[] }>(
    `/organizations/${organizationId}/projects/${projectId}/ci/tokens`
  );
  return res.tokens;
}

export async function createProjectCiToken(
  organizationId: string,
  projectId: string,
  input: { name: string; expiresInDays?: number | null }
): Promise<{ token: PublicCiTokenView; oneTimeToken: string }> {
  return await apiRequest<{ token: PublicCiTokenView; oneTimeToken: string }>(
    `/organizations/${organizationId}/projects/${projectId}/ci/tokens`,
    { method: 'POST', body: input }
  );
}

export async function revokeProjectCiToken(
  organizationId: string,
  projectId: string,
  tokenId: string
): Promise<PublicCiTokenView> {
  const res = await apiRequest<{ token: PublicCiTokenView }>(
    `/organizations/${organizationId}/projects/${projectId}/ci/tokens/${tokenId}`,
    { method: 'DELETE' }
  );
  return res.token;
}

export async function listProjectCiScans(
  organizationId: string,
  projectId: string
): Promise<PublicCiScanMetadataView[]> {
  const res = await apiRequest<{ scans: PublicCiScanMetadataView[] }>(
    `/organizations/${organizationId}/projects/${projectId}/ci/scans`
  );
  return res.scans;
}
