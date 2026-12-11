import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { FindingCategory, FindingStatus, Severity } from '@vibeshield/types';
import {
  cancelScan,
  getFinding,
  getProjectRepository,
  getScan,
  listGitHubInstallations,
  listOrganizations,
  listProjectFindings,
  listProjects,
  listScanOccurrences,
  listScans,
  triggerScan,
  updateFindingStatus,
  type ListFindingsFilters,
} from '@/services/security.service';
import { useAuthStore } from '@/stores/auth-store';

export function useOrganizationsQuery(enabled = true) {
  const accessToken = useAuthStore((s) => s.accessToken);
  return useQuery({
    queryKey: ['organizations'],
    queryFn: listOrganizations,
    enabled: enabled && Boolean(accessToken),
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
  params: { limit?: number; offset?: number } = {}
) {
  return useQuery({
    queryKey: ['scans', organizationId, projectId, params],
    queryFn: () => listScans(organizationId!, projectId!, params),
    enabled: Boolean(organizationId && projectId),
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
    },
  });
}

export function useTriggerScanMutation(organizationId: string | null, projectId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (requestedRef: string) => triggerScan(organizationId!, projectId!, requestedRef),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['scans', organizationId, projectId] });
    },
  });
}

export function useCancelScanMutation(organizationId: string | null, projectId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (scanId: string) => cancelScan(organizationId!, projectId!, scanId),
    onSuccess: (_scan, scanId) => {
      void queryClient.invalidateQueries({ queryKey: ['scans', organizationId, projectId] });
      void queryClient.invalidateQueries({
        queryKey: ['scan', organizationId, projectId, scanId],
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
