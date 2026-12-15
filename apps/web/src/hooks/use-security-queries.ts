import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  isTerminalScanLifecycleStatus,
  type FindingCategory,
  type FindingStatus,
  type Severity,
} from '@vibeshield/types';
import {
  acceptOrganizationInvitation,
  analyzeFindingWithAi,
  archiveProject,
  cancelScan,
  connectProjectRepository,
  createFindingRemediationPr,
  createNotificationWebhook,
  createOrganizationInvitation,
  createProject,
  createProjectCiToken,
  decideFindingSuggestion,
  disconnectProjectRepository,
  generateFindingSuggestion,
  generateSecurityReport,
  getFinding,
  getFindingGitHubCapability,
  getLatestFindingAnalysis,
  getNotificationPreferences,
  getOrganizationSecurityPolicy,
  getOrganizationSecurityPosture,
  getProject,
  getProjectEffectivePolicy,
  getProjectRepository,
  getProjectScanSchedule,
  getScan,
  getUnreadNotificationCount,
  inspectOrganizationInvitation,
  leaveOrganization,
  listFindingAiAuditEvents,
  listFindingPullRequests,
  listFindingSuggestions,
  listGitHubInstallations,
  listGitHubRepositories,
  listNotifications,
  listNotificationWebhookDeliveries,
  listNotificationWebhooks,
  listOrganizationAuditLogs,
  listOrganizationInvitations,
  listOrganizationMembers,
  listOrganizations,
  listPolicyAuditLogs,
  listProjectFindings,
  listProjectCiScans,
  listProjectCiTokens,
  listProjects,
  listReportHistory,
  listReportTypes,
  listScanOccurrences,
  listScans,
  markAllNotificationsRead,
  markNotificationRead,
  previewFindingSuggestionPatch,
  removeOrganizationMember,
  resendOrganizationInvitation,
  restoreProject,
  revokeOrganizationInvitation,
  revokeProjectCiToken,
  startGitHubInstallation,
  syncGitHubInstallationPermissions,
  syncProjectRepository,
  triggerScan,
  updateFindingStatus,
  updateNotificationPreferences,
  updateNotificationWebhook,
  updateOrganizationMemberRole,
  updateOrganizationSecurityPolicy,
  updateProject,
  updateProjectPolicyOverride,
  updateProjectScanSchedule,
  upgradeGitHubInstallationPermissions,
  type ListFindingsFilters,
  type ListScansFilters,
} from '@/services/security.service';
import { useAuthStore } from '@/stores/auth-store';
import type {
  InvitationStatus,
  NotificationEventType,
  OrganizationRole,
  ReportType,
} from '@/types/api';

export function useOrganizationsQuery(enabled = true) {
  const accessToken = useAuthStore((s) => s.accessToken);
  return useQuery({
    queryKey: ['organizations'],
    queryFn: listOrganizations,
    enabled: enabled && Boolean(accessToken),
  });
}

export function useOrganizationSecurityPostureQuery(organizationId: string | null) {
  return useQuery({
    queryKey: ['organization-security-posture', organizationId],
    queryFn: () => getOrganizationSecurityPosture(organizationId!),
    enabled: Boolean(organizationId),
    refetchInterval: (query) => {
      const recentScans = query.state.data?.recentScans;
      if (!recentScans || recentScans.length === 0) return false;
      return recentScans.some((scan) => !isTerminalScanLifecycleStatus(scan.status))
        ? 5_000
        : false;
    },
  });
}

export function useProjectsQuery(
  organizationId: string | null,
  params: {
    page?: number;
    limit?: number;
    search?: string;
    archived?: 'false' | 'true' | 'all';
  } = {}
) {
  return useQuery({
    queryKey: ['projects', organizationId, params],
    queryFn: () => listProjects(organizationId!, params),
    enabled: Boolean(organizationId),
    placeholderData: keepPreviousData,
  });
}

export function useProjectRepositoryQuery(organizationId: string | null, projectId: string | null) {
  return useQuery({
    queryKey: ['project-repository', organizationId, projectId],
    queryFn: () => getProjectRepository(organizationId!, projectId!),
    enabled: Boolean(organizationId && projectId),
    retry: false,
  });
}

export function useScansQuery(
  organizationId: string | null,
  projectId: string | null,
  params: ListScansFilters = {}
) {
  return useQuery({
    queryKey: ['scans', organizationId, projectId, params],
    queryFn: () => listScans(organizationId!, projectId!, params),
    enabled: Boolean(organizationId && projectId),
    placeholderData: keepPreviousData,
    refetchInterval: (query) => {
      const scans = query.state.data?.scans;
      if (!scans || scans.length === 0) return false;
      return scans.some((scan) => !isTerminalScanLifecycleStatus(scan.status)) ? 4_000 : false;
    },
  });
}

export function useScanDetailQuery(
  organizationId: string | null,
  projectId: string | null,
  scanId: string | null
) {
  return useQuery({
    queryKey: ['scan', organizationId, projectId, scanId],
    queryFn: () => getScan(organizationId!, projectId!, scanId!),
    enabled: Boolean(organizationId && projectId && scanId),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      if (!status) return false;
      return !isTerminalScanLifecycleStatus(status) ? 3_000 : false;
    },
  });
}

export function useScanOccurrencesQuery(
  organizationId: string | null,
  projectId: string | null,
  scanId: string | null,
  params: { severity?: Severity; category?: FindingCategory; limit?: number; offset?: number } = {}
) {
  return useQuery({
    queryKey: ['scan-occurrences', organizationId, projectId, scanId, params],
    queryFn: () => listScanOccurrences(organizationId!, projectId!, scanId!, params),
    enabled: Boolean(organizationId && projectId && scanId),
    placeholderData: keepPreviousData,
  });
}

export function useFindingsQuery(
  organizationId: string | null,
  projectId: string | null,
  filters: ListFindingsFilters = {}
) {
  return useQuery({
    queryKey: ['findings', organizationId, projectId, filters],
    queryFn: () => listProjectFindings(organizationId!, projectId!, filters),
    enabled: Boolean(organizationId && projectId),
    placeholderData: keepPreviousData,
  });
}

export function useFindingDetailQuery(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  return useQuery({
    queryKey: ['finding', organizationId, projectId, findingId],
    queryFn: () => getFinding(organizationId!, projectId!, findingId!),
    enabled: Boolean(organizationId && projectId && findingId),
  });
}

export function useUpdateFindingStatusMutation(
  organizationId: string | null,
  projectId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ findingId, status }: { findingId: string; status: FindingStatus }) =>
      updateFindingStatus(organizationId!, projectId!, findingId, status),
    onSuccess: (_updated, variables) => {
      void queryClient.invalidateQueries({ queryKey: ['findings', organizationId, projectId] });
      void queryClient.invalidateQueries({
        queryKey: ['finding', organizationId, projectId, variables.findingId],
      });
      void queryClient.invalidateQueries({
        queryKey: ['organization-security-posture', organizationId],
      });
    },
  });
}

export function useTriggerScanMutation(organizationId: string | null, projectId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (requestedRef: string) => triggerScan(organizationId!, projectId!, requestedRef),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['scans', organizationId, projectId] });
      void queryClient.invalidateQueries({
        queryKey: ['organization-security-posture', organizationId],
      });
    },
  });
}

export function useCancelScanMutation(organizationId: string | null, projectId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (scanId: string) => cancelScan(organizationId!, projectId!, scanId),
    onSettled: (_scan, _err, scanId) => {
      void queryClient.invalidateQueries({ queryKey: ['scans', organizationId, projectId] });
      void queryClient.invalidateQueries({
        queryKey: ['scan', organizationId, projectId, scanId],
      });
      void queryClient.invalidateQueries({
        queryKey: ['organization-security-posture', organizationId],
      });
    },
  });
}

export function useGitHubInstallationsQuery(organizationId: string | null) {
  return useQuery({
    queryKey: ['github-installations', organizationId],
    queryFn: () => listGitHubInstallations(organizationId!),
    enabled: Boolean(organizationId),
  });
}

export function useProjectDetailQuery(organizationId: string | null, projectId: string | null) {
  return useQuery({
    queryKey: ['project', organizationId, projectId],
    queryFn: () => getProject(organizationId!, projectId!),
    enabled: Boolean(organizationId && projectId),
  });
}

export function useCreateProjectMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: { name: string; slug: string; description?: string | null }) =>
      createProject(organizationId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['projects', organizationId] });
      void queryClient.invalidateQueries({
        queryKey: ['organization-security-posture', organizationId],
      });
    },
  });
}

export function useUpdateProjectMutation(organizationId: string | null, projectId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: { name?: string; slug?: string; description?: string | null }) =>
      updateProject(organizationId!, projectId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['projects', organizationId] });
      void queryClient.invalidateQueries({ queryKey: ['project', organizationId, projectId] });
    },
  });
}

export function useArchiveProjectMutation(organizationId: string | null, projectId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => archiveProject(organizationId!, projectId!),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['projects', organizationId] });
      void queryClient.invalidateQueries({ queryKey: ['project', organizationId, projectId] });
      void queryClient.invalidateQueries({
        queryKey: ['organization-security-posture', organizationId],
      });
    },
  });
}

export function useRestoreProjectMutation(organizationId: string | null, projectId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => restoreProject(organizationId!, projectId!),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['projects', organizationId] });
      void queryClient.invalidateQueries({ queryKey: ['project', organizationId, projectId] });
      void queryClient.invalidateQueries({
        queryKey: ['organization-security-posture', organizationId],
      });
    },
  });
}

export function useGitHubRepositoriesQuery(
  organizationId: string | null,
  params: { installationRecordId?: string; page?: number; perPage?: number }
) {
  return useQuery({
    queryKey: ['github-repositories', organizationId, params],
    queryFn: () => listGitHubRepositories(organizationId!, params),
    enabled: Boolean(organizationId && params.installationRecordId),
    retry: false,
  });
}

export function useStartGitHubInstallationMutation(organizationId: string | null) {
  return useMutation({
    mutationFn: (mode: 'install' | 'authorize' = 'install') =>
      startGitHubInstallation(organizationId!, mode),
  });
}

export function useConnectProjectRepositoryMutation(
  organizationId: string | null,
  projectId?: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      targetProjectId?: string;
      installationRecordId: string;
      githubRepositoryId: number;
    }) =>
      connectProjectRepository(organizationId!, input.targetProjectId ?? projectId!, {
        installationRecordId: input.installationRecordId,
        githubRepositoryId: input.githubRepositoryId,
      }),
    onSuccess: (_conn, variables) => {
      const targetId = variables.targetProjectId ?? projectId;
      void queryClient.invalidateQueries({
        queryKey: ['project-repository', organizationId, targetId],
      });
      void queryClient.invalidateQueries({
        queryKey: ['organization-security-posture', organizationId],
      });
    },
  });
}

export function useSyncProjectRepositoryMutation(
  organizationId: string | null,
  projectId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => syncProjectRepository(organizationId!, projectId!),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['project-repository', organizationId, projectId],
      });
      void queryClient.invalidateQueries({
        queryKey: ['organization-security-posture', organizationId],
      });
    },
  });
}

export function useDisconnectProjectRepositoryMutation(
  organizationId: string | null,
  projectId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => disconnectProjectRepository(organizationId!, projectId!),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['project-repository', organizationId, projectId],
      });
      void queryClient.invalidateQueries({
        queryKey: ['organization-security-posture', organizationId],
      });
    },
  });
}

export function useFindingAnalysisQuery(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  return useQuery({
    queryKey: ['finding-ai-analysis', organizationId, projectId, findingId],
    queryFn: () => getLatestFindingAnalysis(organizationId!, projectId!, findingId!),
    enabled: Boolean(organizationId && projectId && findingId),
  });
}

export function useAnalyzeFindingMutation(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (additionalContext?: string) =>
      analyzeFindingWithAi(organizationId!, projectId!, findingId!, additionalContext),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['finding-ai-analysis', organizationId, projectId, findingId],
      });
    },
  });
}

export function useFindingSuggestionsQuery(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  return useQuery({
    queryKey: ['finding-ai-suggestions', organizationId, projectId, findingId],
    queryFn: () => listFindingSuggestions(organizationId!, projectId!, findingId!),
    enabled: Boolean(organizationId && projectId && findingId),
  });
}

export function useGenerateSuggestionMutation(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: { analysisId?: string; additionalContext?: string } = {}) =>
      generateFindingSuggestion(organizationId!, projectId!, findingId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['finding-ai-suggestions', organizationId, projectId, findingId],
      });
    },
  });
}

export function useDecideSuggestionMutation(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      suggestionId,
      decision,
      patchVersion,
      note,
    }: {
      suggestionId: string;
      decision: 'APPROVED' | 'REJECTED';
      patchVersion: number;
      note?: string;
    }) =>
      decideFindingSuggestion(organizationId!, projectId!, findingId!, suggestionId, {
        decision,
        patchVersion,
        note,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['finding-ai-suggestions', organizationId, projectId, findingId],
      });
      void queryClient.invalidateQueries({
        queryKey: ['finding-ai-audit', organizationId, projectId, findingId],
      });
    },
  });
}

export function usePatchPreviewQuery(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null,
  suggestionId: string | null,
  enabled = false
) {
  return useQuery({
    queryKey: ['finding-ai-patch-preview', organizationId, projectId, findingId, suggestionId],
    queryFn: () =>
      previewFindingSuggestionPatch(organizationId!, projectId!, findingId!, suggestionId!),
    enabled: Boolean(enabled && organizationId && projectId && findingId && suggestionId),
  });
}

export function useFindingAiAuditQuery(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  return useQuery({
    queryKey: ['finding-ai-audit', organizationId, projectId, findingId],
    queryFn: () => listFindingAiAuditEvents(organizationId!, projectId!, findingId!),
    enabled: Boolean(organizationId && projectId && findingId),
  });
}

export function useFindingGitHubCapabilityQuery(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  return useQuery({
    queryKey: ['finding-github-capability', organizationId, projectId, findingId],
    queryFn: () => getFindingGitHubCapability(organizationId!, projectId!, findingId!),
    enabled: Boolean(organizationId && projectId && findingId),
  });
}

export function useFindingPullRequestsQuery(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  return useQuery({
    queryKey: ['finding-pull-requests', organizationId, projectId, findingId],
    queryFn: () => listFindingPullRequests(organizationId!, projectId!, findingId!),
    enabled: Boolean(organizationId && projectId && findingId),
  });
}

export function useCreateRemediationPrMutation(
  organizationId: string | null,
  projectId: string | null,
  findingId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      suggestionId,
      patchVersion,
      baseBranch,
    }: {
      suggestionId: string;
      patchVersion: number;
      baseBranch?: string;
    }) =>
      createFindingRemediationPr(organizationId!, projectId!, findingId!, suggestionId, {
        patchVersion,
        baseBranch,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['finding-pull-requests', organizationId, projectId, findingId],
      });
      void queryClient.invalidateQueries({
        queryKey: ['finding-ai-audit', organizationId, projectId, findingId],
      });
    },
  });
}

export function useUpgradeInstallationPermissionsMutation(organizationId: string | null) {
  return useMutation({
    mutationFn: (installationRecordId: string) =>
      upgradeGitHubInstallationPermissions(organizationId!, installationRecordId),
  });
}

export function useSyncInstallationPermissionsMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (installationRecordId: string) =>
      syncGitHubInstallationPermissions(organizationId!, installationRecordId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['github-installations', organizationId] });
      void queryClient.invalidateQueries({
        queryKey: ['finding-github-capability', organizationId],
      });
    },
  });
}

export function useOrganizationMembersQuery(
  organizationId: string | null,
  params: { page?: number; limit?: number; search?: string } = {}
) {
  return useQuery({
    queryKey: ['organization-members', organizationId, params],
    queryFn: () => listOrganizationMembers(organizationId!, params),
    enabled: Boolean(organizationId),
    placeholderData: keepPreviousData,
  });
}

export function useOrganizationInvitationsQuery(
  organizationId: string | null,
  params: { status?: InvitationStatus; page?: number; limit?: number } = {}
) {
  return useQuery({
    queryKey: ['organization-invitations', organizationId, params],
    queryFn: () => listOrganizationInvitations(organizationId!, params),
    enabled: Boolean(organizationId),
    placeholderData: keepPreviousData,
  });
}

export function useOrganizationAuditLogsQuery(organizationId: string | null) {
  return useQuery({
    queryKey: ['organization-audit-logs', organizationId],
    queryFn: () => listOrganizationAuditLogs(organizationId!),
    enabled: Boolean(organizationId),
  });
}

export function useCreateInvitationMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: { email: string; role: OrganizationRole }) =>
      createOrganizationInvitation(organizationId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['organization-invitations', organizationId],
      });
      void queryClient.invalidateQueries({ queryKey: ['organization-audit-logs', organizationId] });
    },
  });
}

export function useResendInvitationMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (invitationId: string) =>
      resendOrganizationInvitation(organizationId!, invitationId),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['organization-invitations', organizationId],
      });
      void queryClient.invalidateQueries({ queryKey: ['organization-audit-logs', organizationId] });
    },
  });
}

export function useRevokeInvitationMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (invitationId: string) =>
      revokeOrganizationInvitation(organizationId!, invitationId),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['organization-invitations', organizationId],
      });
      void queryClient.invalidateQueries({ queryKey: ['organization-audit-logs', organizationId] });
    },
  });
}

export function useUpdateMemberRoleMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ membershipId, role }: { membershipId: string; role: OrganizationRole }) =>
      updateOrganizationMemberRole(organizationId!, membershipId, role),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['organization-members', organizationId] });
      void queryClient.invalidateQueries({ queryKey: ['organization-audit-logs', organizationId] });
    },
  });
}

export function useRemoveMemberMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (membershipId: string) => removeOrganizationMember(organizationId!, membershipId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['organization-members', organizationId] });
      void queryClient.invalidateQueries({ queryKey: ['organization-audit-logs', organizationId] });
    },
  });
}

export function useLeaveOrganizationMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => leaveOrganization(organizationId!),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['organizations'] });
    },
  });
}

export function useInspectInvitationQuery(token: string | null) {
  return useQuery({
    queryKey: ['organization-invitation-inspect', token],
    queryFn: () => inspectOrganizationInvitation(token!),
    enabled: Boolean(token && token.trim().length > 0),
    retry: false,
  });
}

export function useAcceptInvitationMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (token: string) => acceptOrganizationInvitation(token),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['organizations'] });
    },
  });
}

export function useOrganizationPolicyQuery(organizationId: string | null) {
  return useQuery({
    queryKey: ['organization-policy', organizationId],
    queryFn: () => getOrganizationSecurityPolicy(organizationId!),
    enabled: Boolean(organizationId),
  });
}

export function useUpdateOrganizationPolicyMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: Parameters<typeof updateOrganizationSecurityPolicy>[1]) =>
      updateOrganizationSecurityPolicy(organizationId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['organization-policy', organizationId] });
      void queryClient.invalidateQueries({ queryKey: ['policy-audit-logs', organizationId] });
      void queryClient.invalidateQueries({ queryKey: ['project-policy', organizationId] });
    },
  });
}

export function usePolicyAuditLogsQuery(organizationId: string | null, projectId?: string) {
  return useQuery({
    queryKey: ['policy-audit-logs', organizationId, projectId ?? null],
    queryFn: () => listPolicyAuditLogs(organizationId!, projectId),
    enabled: Boolean(organizationId),
  });
}

export function useProjectEffectivePolicyQuery(
  organizationId: string | null,
  projectId: string | null
) {
  return useQuery({
    queryKey: ['project-policy', organizationId, projectId],
    queryFn: () => getProjectEffectivePolicy(organizationId!, projectId!),
    enabled: Boolean(organizationId && projectId),
  });
}

export function useUpdateProjectPolicyOverrideMutation(
  organizationId: string | null,
  projectId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: Parameters<typeof updateProjectPolicyOverride>[2]) =>
      updateProjectPolicyOverride(organizationId!, projectId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['project-policy', organizationId, projectId],
      });
      void queryClient.invalidateQueries({ queryKey: ['policy-audit-logs', organizationId] });
    },
  });
}

export function useProjectScheduleQuery(organizationId: string | null, projectId: string | null) {
  return useQuery({
    queryKey: ['project-schedule', organizationId, projectId],
    queryFn: () => getProjectScanSchedule(organizationId!, projectId!),
    enabled: Boolean(organizationId && projectId),
  });
}

export function useUpdateProjectScheduleMutation(
  organizationId: string | null,
  projectId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: Parameters<typeof updateProjectScanSchedule>[2]) =>
      updateProjectScanSchedule(organizationId!, projectId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['project-schedule', organizationId, projectId],
      });
      void queryClient.invalidateQueries({ queryKey: ['policy-audit-logs', organizationId] });
    },
  });
}

export function useNotificationsQuery(
  organizationId: string | null,
  params: {
    page?: number;
    limit?: number;
    eventType?: NotificationEventType;
    severity?: Severity;
    unreadOnly?: boolean;
  } = {}
) {
  return useQuery({
    queryKey: ['notifications', organizationId, params],
    queryFn: () => listNotifications(organizationId!, params),
    enabled: Boolean(organizationId),
    placeholderData: keepPreviousData,
  });
}

export function useUnreadNotificationCountQuery(organizationId: string | null) {
  return useQuery({
    queryKey: ['notifications-unread-count', organizationId],
    queryFn: () => getUnreadNotificationCount(organizationId!),
    enabled: Boolean(organizationId),
  });
}

export function useMarkNotificationReadMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (notificationId: string) => markNotificationRead(organizationId!, notificationId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['notifications', organizationId] });
      void queryClient.invalidateQueries({
        queryKey: ['notifications-unread-count', organizationId],
      });
    },
  });
}

export function useMarkAllNotificationsReadMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => markAllNotificationsRead(organizationId!),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['notifications', organizationId] });
      void queryClient.invalidateQueries({
        queryKey: ['notifications-unread-count', organizationId],
      });
    },
  });
}

export function useNotificationPreferencesQuery(organizationId: string | null) {
  return useQuery({
    queryKey: ['notification-preferences', organizationId],
    queryFn: () => getNotificationPreferences(organizationId!),
    enabled: Boolean(organizationId),
  });
}

export function useUpdateNotificationPreferencesMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: Parameters<typeof updateNotificationPreferences>[1]) =>
      updateNotificationPreferences(organizationId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['notification-preferences', organizationId],
      });
    },
  });
}

export function useNotificationWebhooksQuery(organizationId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['notification-webhooks', organizationId],
    queryFn: () => listNotificationWebhooks(organizationId!),
    enabled: Boolean(organizationId) && enabled,
  });
}

export function useCreateNotificationWebhookMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: Parameters<typeof createNotificationWebhook>[1]) =>
      createNotificationWebhook(organizationId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['notification-webhooks', organizationId] });
    },
  });
}

export function useUpdateNotificationWebhookMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({
      webhookId,
      input,
    }: {
      webhookId: string;
      input: Parameters<typeof updateNotificationWebhook>[2];
    }) => updateNotificationWebhook(organizationId!, webhookId, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['notification-webhooks', organizationId] });
    },
  });
}

export function useNotificationWebhookDeliveriesQuery(
  organizationId: string | null,
  enabled = true
) {
  return useQuery({
    queryKey: ['notification-webhook-deliveries', organizationId],
    queryFn: () => listNotificationWebhookDeliveries(organizationId!),
    enabled: Boolean(organizationId) && enabled,
  });
}

export function useReportTypesQuery(organizationId: string | null) {
  return useQuery({
    queryKey: ['report-types', organizationId],
    queryFn: () => listReportTypes(organizationId!),
    enabled: Boolean(organizationId),
  });
}

export function useReportHistoryQuery(
  organizationId: string | null,
  params: { page?: number; limit?: number; reportType?: ReportType } = {}
) {
  return useQuery({
    queryKey: ['report-history', organizationId, params],
    queryFn: () => listReportHistory(organizationId!, params),
    enabled: Boolean(organizationId),
    placeholderData: keepPreviousData,
  });
}

export function useGenerateReportMutation(organizationId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: Parameters<typeof generateSecurityReport>[1]) =>
      generateSecurityReport(organizationId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['report-history', organizationId] });
    },
  });
}

export function useProjectCiTokensQuery(
  organizationId: string | null,
  projectId: string | null,
  enabled = true
) {
  return useQuery({
    queryKey: ['project-ci-tokens', organizationId, projectId],
    queryFn: () => listProjectCiTokens(organizationId!, projectId!),
    enabled: Boolean(organizationId && projectId) && enabled,
  });
}

export function useCreateProjectCiTokenMutation(
  organizationId: string | null,
  projectId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: { name: string; expiresInDays?: number | null }) =>
      createProjectCiToken(organizationId!, projectId!, input),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['project-ci-tokens', organizationId, projectId],
      });
    },
  });
}

export function useRevokeProjectCiTokenMutation(
  organizationId: string | null,
  projectId: string | null
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (tokenId: string) => revokeProjectCiToken(organizationId!, projectId!, tokenId),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ['project-ci-tokens', organizationId, projectId],
      });
    },
  });
}

export function useProjectCiScansQuery(organizationId: string | null, projectId: string | null) {
  return useQuery({
    queryKey: ['project-ci-scans', organizationId, projectId],
    queryFn: () => listProjectCiScans(organizationId!, projectId!),
    enabled: Boolean(organizationId && projectId),
  });
}
