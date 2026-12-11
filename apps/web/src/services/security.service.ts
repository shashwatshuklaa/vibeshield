import type { FindingCategory, FindingStatus, Severity } from '@vibeshield/types';
import { apiRequest } from '@/lib/api-client';
import type {
  GitHubInstallationView,
  OrganizationSummary,
  PaginatedFindingsResponse,
  PaginatedProjectsResponse,
  PaginatedScanOccurrencesResponse,
  PaginatedScansResponse,
  ProjectRepositoryConnectionView,
  PublicProject,
  PublicScanRecord,
  PublicVulnerabilityFinding,
} from '@/types/api';

export async function listOrganizations(): Promise<OrganizationSummary[]> {
  const res = await apiRequest<{ organizations: OrganizationSummary[] }>('/organizations');
  return res.organizations;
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

export async function getProjectRepository(
  organizationId: string,
  projectId: string
): Promise<ProjectRepositoryConnectionView | null> {
  const res = await apiRequest<{ repository: ProjectRepositoryConnectionView | null }>(
    `/organizations/${organizationId}/projects/${projectId}/repository`
  );
  return res.repository ?? null;
}

export async function listScans(
  organizationId: string,
  projectId: string,
  params: { limit?: number; offset?: number } = {}
): Promise<PaginatedScansResponse> {
  const qs = new URLSearchParams();
  if (params.limit !== undefined) qs.set('limit', String(params.limit));
  if (params.offset !== undefined) qs.set('offset', String(params.offset));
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
