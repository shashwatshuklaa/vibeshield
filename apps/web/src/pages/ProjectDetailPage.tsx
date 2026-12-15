import * as React from 'react';
import {
  Activity,
  Archive,
  ArrowLeft,
  GitBranch,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Unlink,
} from 'lucide-react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ProjectCiIntegrationSection } from '@/components/ci/ProjectCiIntegrationSection';
import { ProjectPolicyAndScheduleSection } from '@/components/policies/ProjectPolicyAndScheduleSection';
import { TriggerScanForm } from '@/components/scans/TriggerScanForm';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  ScanStatusBadge,
} from '@/components/ui/state-panels';
import {
  useArchiveProjectMutation,
  useDisconnectProjectRepositoryMutation,
  useFindingsQuery,
  useOrganizationsQuery,
  useProjectDetailQuery,
  useProjectRepositoryQuery,
  useRestoreProjectMutation,
  useScansQuery,
  useSyncProjectRepositoryMutation,
  useUpdateProjectMutation,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import { canTriggerScans } from '@/types/api';
import { canArchiveProjects, canManageGitHubIntegrations, canManageProjects } from '@/types/api';

export function ProjectDetailPage() {
  const { projectId = '' } = useParams<{ projectId: string }>();
  const navigate = useNavigate();
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const setSelectedProjectId = useAuthStore((s) => s.setSelectedProjectId);

  React.useEffect(() => {
    if (projectId) {
      setSelectedProjectId(projectId);
    }
  }, [projectId, setSelectedProjectId]);

  const orgsQuery = useOrganizationsQuery();
  const activeOrg =
    (orgsQuery.data ?? []).find((o) => o.id === selectedOrganizationId) ??
    orgsQuery.data?.[0] ??
    null;

  const projectQuery = useProjectDetailQuery(activeOrg?.id ?? null, projectId);
  const repoQuery = useProjectRepositoryQuery(activeOrg?.id ?? null, projectId);
  const scansQuery = useScansQuery(activeOrg?.id ?? null, projectId, { limit: 1 });
  const findingsQuery = useFindingsQuery(activeOrg?.id ?? null, projectId, { limit: 50 });

  const updateMutation = useUpdateProjectMutation(activeOrg?.id ?? null, projectId);
  const archiveMutation = useArchiveProjectMutation(activeOrg?.id ?? null, projectId);
  const restoreMutation = useRestoreProjectMutation(activeOrg?.id ?? null, projectId);
  const syncRepoMutation = useSyncProjectRepositoryMutation(activeOrg?.id ?? null, projectId);
  const disconnectRepoMutation = useDisconnectProjectRepositoryMutation(
    activeOrg?.id ?? null,
    projectId
  );

  const project = projectQuery.data;
  const [editName, setEditName] = React.useState('');
  const [editDescription, setEditDescription] = React.useState('');
  const [actionError, setActionError] = React.useState<string | null>(null);
  const [actionNotice, setActionNotice] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (project) {
      setEditName(project.name);
      setEditDescription(project.description ?? '');
    }
  }, [project]);

  const allowEdit = canManageProjects(activeOrg?.role);
  const allowArchive = canArchiveProjects(activeOrg?.role);
  const allowGitHub = canManageGitHubIntegrations(activeOrg?.role);
  const allowTriggerScan = canTriggerScans(activeOrg?.role);

  if (orgsQuery.isError) {
    return (
      <ErrorState message={orgsQuery.error.message} onRetry={() => void orgsQuery.refetch()} />
    );
  }

  if (projectQuery.isLoading) {
    return <LoadingState label="Loading project details..." />;
  }

  if (projectQuery.isError) {
    const runProjectAction = async (
      fn: () => Promise<unknown>,
      successMessage: string,
      fallbackErr: string
    ) => {
      setActionError(null);
      setActionNotice(null);
      try {
        await fn();
        setActionNotice(successMessage);
      } catch (err) {
        setActionError(err instanceof Error ? err.message : fallbackErr);
      }
    };

    return (
      <ErrorState
        message={projectQuery.error.message}
        onRetry={() => void projectQuery.refetch()}
      />
    );
  }

  if (!project) {
    const runProjectAction = async (
      fn: () => Promise<unknown>,
      successMessage: string,
      fallbackErr: string
    ) => {
      setActionError(null);
      setActionNotice(null);
      try {
        await fn();
        setActionNotice(successMessage);
      } catch (err) {
        setActionError(err instanceof Error ? err.message : fallbackErr);
      }
    };

    return (
      <EmptyState
        title="Project not found"
        description="The requested project could not be loaded for the active organization."
      />
    );
  }

  const latestScan = scansQuery.data?.scans?.[0] ?? null;
  const openFindings = (findingsQuery.data?.findings ?? []).filter((f) => f.status === 'OPEN');

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setActionNotice(null);
    try {
      await updateMutation.mutateAsync({
        name: editName.trim(),
        description: editDescription.trim() ? editDescription.trim() : null,
      });
      setActionNotice('Project details updated.');
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to update project.');
    }
  };

  const runProjectAction = async (
    fn: () => Promise<unknown>,
    successMessage: string,
    fallbackErr: string
  ) => {
    setActionError(null);
    setActionNotice(null);
    try {
      await fn();
      setActionNotice(successMessage);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : fallbackErr);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Link
          to="/projects"
          className="inline-flex w-fit items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back to Projects
        </Link>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-xl font-semibold tracking-tight text-zinc-100">{project.name}</h1>
            <span className="font-mono text-xs text-zinc-500">{project.slug}</span>
            {project.archivedAt ? (
              <Badge variant="warning">ARCHIVED</Badge>
            ) : (
              <Badge variant="success">ACTIVE</Badge>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Link
              to="/scans"
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-900 px-3 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
            >
              <Activity className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              Scans
            </Link>
            <Link
              to="/findings"
              className="inline-flex h-8 items-center gap-1.5 rounded-md bg-emerald-600 px-3 text-xs font-medium text-zinc-950 hover:bg-emerald-500"
            >
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              Findings ({findingsQuery.isLoading ? '—' : openFindings.length})
            </Link>
          </div>
        </div>
        <p className="text-xs text-zinc-400">
          Created {formatDateTime(project.createdAt)} · Updated {formatDateTime(project.updatedAt)}
        </p>
      </div>

      {actionError ? <ErrorState title="Action failed" message={actionError} /> : null}
      {actionNotice ? (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {actionNotice}
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Connected Repository */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Connected Repository</CardTitle>
              <CardDescription>GitHub source binding for automated scans</CardDescription>
            </div>
            {repoQuery.data && allowGitHub ? (
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={syncRepoMutation.isPending}
                  onClick={() =>
                    void runProjectAction(
                      () => syncRepoMutation.mutateAsync(),
                      'Repository metadata synced.',
                      'Failed to sync repository.'
                    )
                  }
                >
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  Sync
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={disconnectRepoMutation.isPending}
                  onClick={() =>
                    void runProjectAction(
                      () => disconnectRepoMutation.mutateAsync(),
                      'Repository disconnected.',
                      'Failed to disconnect repository.'
                    )
                  }
                  className="text-red-300 hover:text-red-200"
                >
                  <Unlink className="h-3.5 w-3.5" aria-hidden="true" />
                  Disconnect
                </Button>
              </div>
            ) : null}
          </CardHeader>
          <CardContent>
            {repoQuery.isLoading ? (
              <LoadingState label="Checking repository connection..." />
            ) : !repoQuery.data ? (
              <EmptyState
                title="No repository connected"
                description="Connect a GitHub repository from the onboarding workflow or Integrations page."
              />
            ) : (
              <div className="flex flex-col gap-2 text-xs">
                <div className="flex justify-between border-b border-zinc-800/70 py-2">
                  <span className="text-zinc-400">Repository</span>
                  <span className="inline-flex items-center gap-1.5 font-medium text-zinc-100">
                    <GitBranch className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                    {repoQuery.data.fullName}
                  </span>
                </div>
                <div className="flex justify-between border-b border-zinc-800/70 py-2">
                  <span className="text-zinc-400">Default Branch</span>
                  <span className="font-mono text-zinc-200">{repoQuery.data.defaultBranch}</span>
                </div>
                <div className="flex justify-between border-b border-zinc-800/70 py-2">
                  <span className="text-zinc-400">Access State</span>
                  <Badge variant="neutral">{repoQuery.data.repositoryAccessState}</Badge>
                </div>
                <div className="flex justify-between py-2">
                  <span className="text-zinc-400">Last Synced</span>
                  <span className="text-zinc-300">
                    {formatDateTime(repoQuery.data.lastSyncedAt)}
                  </span>
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Latest Scan & Findings Summary */}
        <Card>
          <CardHeader>
            <CardTitle>Security Posture</CardTitle>
            <CardDescription>Latest scan execution and finding counts</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-xs">
            <div className="flex items-center justify-between border-b border-zinc-800/70 py-2">
              <span className="text-zinc-400">Latest Scan</span>
              {scansQuery.isLoading ? (
                <span className="text-zinc-500">Loading...</span>
              ) : latestScan ? (
                <Link to={`/scans/${latestScan.id}`} className="inline-flex items-center gap-2">
                  <ScanStatusBadge status={latestScan.status} />
                </Link>
              ) : (
                <Badge variant="neutral">NO SCANS YET</Badge>
              )}
            </div>
            <div className="flex items-center justify-between border-b border-zinc-800/70 py-2">
              <span className="text-zinc-400">Open Findings</span>
              <span className="font-semibold tabular-nums text-zinc-100">
                {findingsQuery.isLoading ? '—' : openFindings.length}
              </span>
            </div>
            <div className="flex items-center justify-between py-2">
              <span className="text-zinc-400">Total Findings Recorded</span>
              <span className="tabular-nums text-zinc-300">
                {findingsQuery.isLoading ? '—' : (findingsQuery.data?.total ?? 0)}
              </span>
            </div>
            {allowTriggerScan && activeOrg && !project.archivedAt ? (
              <div className="border-t border-zinc-800/70 pt-3">
                <TriggerScanForm
                  organizationId={activeOrg.id}
                  projectId={project.id}
                  onScanCreated={(scan) => navigate(`/scans/${scan.id}`)}
                />
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      {/* Project Settings */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle>Project Settings</CardTitle>
            <CardDescription>Update project metadata or archive state</CardDescription>
          </div>
          {allowArchive ? (
            project.archivedAt ? (
              <Button
                size="sm"
                variant="outline"
                disabled={restoreMutation.isPending}
                onClick={() =>
                  void runProjectAction(
                    () => restoreMutation.mutateAsync(),
                    'Project restored.',
                    'Failed to restore project.'
                  )
                }
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Restore Project
              </Button>
            ) : (
              <Button
                size="sm"
                variant="outline"
                disabled={archiveMutation.isPending}
                onClick={() =>
                  void runProjectAction(
                    () => archiveMutation.mutateAsync(),
                    'Project archived.',
                    'Failed to archive project.'
                  )
                }
              >
                <Archive className="h-3.5 w-3.5" aria-hidden="true" />
                Archive Project
              </Button>
            )
          ) : null}
        </CardHeader>
        <CardContent>
          {allowEdit ? (
            <form onSubmit={(e) => void handleSaveSettings(e)} className="flex flex-col gap-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="edit-project-name" className="text-xs font-medium text-zinc-300">
                    Project Name
                  </label>
                  <Input
                    id="edit-project-name"
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    minLength={2}
                    required
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="edit-project-desc" className="text-xs font-medium text-zinc-300">
                    Description
                  </label>
                  <Input
                    id="edit-project-desc"
                    value={editDescription}
                    onChange={(e) => setEditDescription(e.target.value)}
                  />
                </div>
              </div>
              <div className="flex items-center justify-between border-t border-zinc-800/70 pt-3">
                <span className="text-[11px] text-zinc-500">
                  Permanent project deletion is not currently supported; use Archive to retire a
                  project.
                </span>
                <Button type="submit" size="sm" disabled={updateMutation.isPending}>
                  {updateMutation.isPending ? 'Saving...' : 'Save Changes'}
                </Button>
              </div>
            </form>
          ) : (
            <p className="text-xs text-zinc-400">
              Read-only role ({activeOrg?.role}): project settings require Member or higher.
            </p>
          )}
        </CardContent>
      </Card>

      {activeOrg && project ? (
        <>
          <ProjectPolicyAndScheduleSection
            organizationId={activeOrg.id}
            projectId={project.id}
            actorRole={activeOrg.role}
          />
          <ProjectCiIntegrationSection
            organizationId={activeOrg.id}
            projectId={project.id}
            actorRole={activeOrg.role}
          />
        </>
      ) : null}
    </div>
  );
}
