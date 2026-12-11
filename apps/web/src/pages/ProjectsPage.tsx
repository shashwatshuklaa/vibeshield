import * as React from 'react';
import { Activity, FolderGit2, GitBranch, Plus, Search, ShieldAlert } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  ScanStatusBadge,
} from '@/components/ui/state-panels';
import {
  useOrganizationsQuery,
  useProjectRepositoryQuery,
  useProjectsQuery,
  useScansQuery,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import { canManageProjects, type PublicProject } from '@/types/api';

function ProjectRow({
  organizationId,
  project,
}: {
  organizationId: string;
  project: PublicProject;
}) {
  const setSelectedProjectId = useAuthStore((s) => s.setSelectedProjectId);
  const repoQuery = useProjectRepositoryQuery(organizationId, project.id);
  const scansQuery = useScansQuery(organizationId, project.id, { limit: 1 });
  const latestScan = scansQuery.data?.scans[0] ?? null;

  return (
    <Card className="border-zinc-800/90 bg-zinc-900/50">
      <CardContent className="flex flex-col gap-4 pt-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <FolderGit2 className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
            <Link
              to={`/projects/${project.id}`}
              onClick={() => setSelectedProjectId(project.id)}
              className="truncate text-sm font-semibold text-zinc-100 hover:text-emerald-300"
            >
              {project.name}
            </Link>
            <span className="font-mono text-xs text-zinc-500">{project.slug}</span>
            {project.archivedAt ? <Badge variant="warning">ARCHIVED</Badge> : null}
          </div>

          {project.description ? (
            <p className="mt-1 line-clamp-2 text-xs text-zinc-400">{project.description}</p>
          ) : null}

          <div className="mt-2.5 flex flex-wrap items-center gap-3 text-xs text-zinc-400">
            {repoQuery.isLoading ? (
              <span className="text-zinc-500">Checking repository link...</span>
            ) : repoQuery.data ? (
              <>
                <span className="inline-flex items-center gap-1 text-zinc-300">
                  <GitBranch className="h-3.5 w-3.5 text-zinc-500" aria-hidden="true" />
                  {repoQuery.data.fullName}
                </span>
                <Badge variant="neutral">{repoQuery.data.defaultBranch}</Badge>
              </>
            ) : (
              <span className="text-zinc-500">No GitHub repository connected</span>
            )}

            <span className="text-zinc-600">·</span>

            {scansQuery.isLoading ? (
              <span className="text-zinc-500">Loading latest scan...</span>
            ) : latestScan ? (
              <span className="inline-flex items-center gap-2">
                <ScanStatusBadge status={latestScan.status} />
                <span className="text-[11px] text-zinc-500">
                  {formatDateTime(latestScan.queuedAt)}
                </span>
              </span>
            ) : (
              <span className="text-zinc-500">No scans yet</span>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <Link
            to={`/projects/${project.id}`}
            onClick={() => setSelectedProjectId(project.id)}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-3 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
          >
            Details
          </Link>
          <Link
            to="/scans"
            onClick={() => setSelectedProjectId(project.id)}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-3 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
          >
            <Activity className="h-3.5 w-3.5 text-zinc-400" aria-hidden="true" />
            Scans
          </Link>
          <Link
            to="/findings"
            onClick={() => setSelectedProjectId(project.id)}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-950 px-3 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
          >
            <ShieldAlert className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            Findings
          </Link>
        </div>
      </CardContent>
    </Card>
  );
}

export function ProjectsPage() {
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const orgsQuery = useOrganizationsQuery();
  const organizations = orgsQuery.data ?? [];
  const activeOrg =
    organizations.find((o) => o.id === selectedOrganizationId) ?? organizations[0] ?? null;

  const [search, setSearch] = React.useState('');
  const [archived, setArchived] = React.useState<'false' | 'true' | 'all'>('false');

  const projectsQuery = useProjectsQuery(activeOrg?.id ?? null, {
    page: 1,
    limit: 25,
    search: search.trim() || undefined,
    archived,
  });

  if (orgsQuery.isLoading) {
    return <LoadingState label="Loading organization..." />;
  }

  if (!activeOrg) {
    return (
      <EmptyState
        title="No organization selected"
        description="Select or join an organization to view projects."
      />
    );
  }

  const projects = projectsQuery.data?.projects ?? [];
  const allowCreate = canManageProjects(activeOrg.role);

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Projects</h1>
          <p className="text-xs text-zinc-400">
            Repositories and security baselines scoped to {activeOrg.name}
          </p>
        </div>
        {allowCreate ? (
          <Link
            to="/projects/new"
            className="inline-flex h-8 w-fit items-center gap-1.5 rounded-md bg-emerald-600 px-3 text-xs font-medium text-zinc-950 hover:bg-emerald-500"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            Create Project
          </Link>
        ) : null}
      </div>

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Project Directory</CardTitle>
            <CardDescription>
              {projectsQuery.data
                ? `${projectsQuery.data.pagination.total} project(s)`
                : 'Loading directory'}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-zinc-500"
                aria-hidden="true"
              />
              <Input
                aria-label="Search projects"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search projects..."
                className="w-52 pl-8 text-xs"
              />
            </div>
            <Select
              aria-label="Archive filter"
              value={archived}
              onChange={(e) => setArchived(e.target.value as 'false' | 'true' | 'all')}
              className="text-xs"
            >
              <option value="false">Active only</option>
              <option value="true">Archived only</option>
              <option value="all">All projects</option>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          {projectsQuery.isLoading ? (
            <LoadingState label="Loading projects..." />
          ) : projectsQuery.isError ? (
            <ErrorState
              message={projectsQuery.error.message}
              onRetry={() => void projectsQuery.refetch()}
            />
          ) : projects.length === 0 ? (
            <EmptyState
              title="No matching projects"
              description="No projects matched your current filter in this organization."
            />
          ) : (
            <div className="flex flex-col gap-3">
              {projects.map((project) => (
                <ProjectRow key={project.id} organizationId={activeOrg.id} project={project} />
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
