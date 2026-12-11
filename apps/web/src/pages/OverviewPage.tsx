import { Activity, ArrowRight, FolderGit2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { FindingStatusValue, Severity } from '@vibeshield/types';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  EmptyState,
  ErrorState,
  FindingStatusBadge,
  LoadingState,
  ScanStatusBadge,
  SeverityBadge,
} from '@/components/ui/state-panels';
import {
  useFindingsQuery,
  useOrganizationsQuery,
  useProjectsQuery,
  useScansQuery,
} from '@/hooks/use-security-queries';
import { formatDateTime, formatShortSha } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';

const SEVERITY_COLORS: Record<Severity, string> = {
  [Severity.CRITICAL]: '#ef4444',
  [Severity.HIGH]: '#f59e0b',
  [Severity.MEDIUM]: '#38bdf8',
  [Severity.LOW]: '#a1a1aa',
  [Severity.INFO]: '#71717a',
};

export function OverviewPage() {
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const selectedProjectId = useAuthStore((s) => s.selectedProjectId);
  const setSelectedProjectId = useAuthStore((s) => s.setSelectedProjectId);

  const orgsQuery = useOrganizationsQuery();
  const organizations = orgsQuery.data ?? [];
  const activeOrg =
    organizations.find((o) => o.id === selectedOrganizationId) ?? organizations[0] ?? null;

  const projectsQuery = useProjectsQuery(activeOrg?.id ?? null, { limit: 10, archived: 'false' });
  const projects = projectsQuery.data?.projects ?? [];
  const activeProject = projects.find((p) => p.id === selectedProjectId) ?? projects[0] ?? null;

  const scansQuery = useScansQuery(activeOrg?.id ?? null, activeProject?.id ?? null, { limit: 5 });
  const scans = scansQuery.data?.scans ?? [];
  const latestScan = scans[0] ?? null;

  const findingsQuery = useFindingsQuery(activeOrg?.id ?? null, activeProject?.id ?? null, {
    limit: 50,
  });
  const findings = findingsQuery.data?.findings ?? [];

  if (orgsQuery.isLoading) {
    return <LoadingState label="Loading organization security posture..." />;
  }

  if (orgsQuery.isError) {
    return (
      <ErrorState message={orgsQuery.error.message} onRetry={() => void orgsQuery.refetch()} />
    );
  }

  if (!activeOrg) {
    return (
      <EmptyState
        title="No organization membership found"
        description="Your account does not belong to an active VibeShield organization yet."
      />
    );
  }

  const openFindings = findings.filter((f) => f.status === FindingStatusValue.OPEN);
  const criticalHighCount = openFindings.filter(
    (f) => f.severity === Severity.CRITICAL || f.severity === Severity.HIGH
  ).length;

  const severityCounts: Array<{ severity: Severity; count: number }> = [
    {
      severity: Severity.CRITICAL,
      count: openFindings.filter((f) => f.severity === Severity.CRITICAL).length,
    },
    {
      severity: Severity.HIGH,
      count: openFindings.filter((f) => f.severity === Severity.HIGH).length,
    },
    {
      severity: Severity.MEDIUM,
      count: openFindings.filter((f) => f.severity === Severity.MEDIUM).length,
    },
    {
      severity: Severity.LOW,
      count: openFindings.filter((f) => f.severity === Severity.LOW).length,
    },
    {
      severity: Severity.INFO,
      count: openFindings.filter((f) => f.severity === Severity.INFO).length,
    },
  ];

  const hasChartData = severityCounts.some((entry) => entry.count > 0);

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
            Security Posture Overview
          </h1>
          <p className="text-xs text-zinc-400">
            Organization: <span className="text-zinc-200">{activeOrg.name}</span>
            {activeProject ? (
              <>
                {' '}
                · Active project: <span className="text-zinc-200">{activeProject.name}</span>
              </>
            ) : null}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            to="/scans"
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-900 px-3 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
          >
            <Activity className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            View Scans
          </Link>
          <Link
            to="/findings"
            className="inline-flex h-8 items-center gap-1.5 rounded-md bg-emerald-600 px-3 text-xs font-medium text-zinc-950 hover:bg-emerald-500"
          >
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
            Explore Findings
          </Link>
        </div>
      </div>

      {/* Key Posture Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="pt-4">
            <div className="text-xs text-zinc-400">Active Projects</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-100">
              {projectsQuery.isLoading ? '—' : (projectsQuery.data?.pagination.total ?? 0)}
            </div>
            <div className="mt-1 text-[11px] text-zinc-500">Scoped to {activeOrg.slug}</div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-4">
            <div className="text-xs text-zinc-400">Open Findings (Project)</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-100">
              {!activeProject
                ? 'N/A'
                : findingsQuery.isLoading
                  ? '—'
                  : findingsQuery.isError
                    ? 'Unavailable'
                    : openFindings.length}
            </div>
            <div className="mt-1 text-[11px] text-zinc-500">
              {activeProject ? activeProject.name : 'Select a project'}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-4">
            <div className="text-xs text-zinc-400">Critical & High Open</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-100">
              {!activeProject
                ? 'N/A'
                : findingsQuery.isLoading
                  ? '—'
                  : findingsQuery.isError
                    ? 'Unavailable'
                    : criticalHighCount}
            </div>
            <div className="mt-1 text-[11px] text-zinc-500">Requires security triage</div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-4">
            <div className="text-xs text-zinc-400">Latest Scan Status</div>
            <div className="mt-2">
              {!activeProject ? (
                <span className="text-sm text-zinc-500">No project</span>
              ) : scansQuery.isLoading ? (
                <span className="text-sm text-zinc-500">Loading...</span>
              ) : latestScan ? (
                <ScanStatusBadge status={latestScan.status} />
              ) : (
                <Badge variant="neutral">NO SCANS YET</Badge>
              )}
            </div>
            <div className="mt-1.5 text-[11px] text-zinc-500">
              {latestScan
                ? `Queued ${formatDateTime(latestScan.queuedAt)}`
                : 'Trigger a scan to begin'}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Severity Distribution + Scanner Coverage */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Vulnerability Summary by Severity</CardTitle>
            <CardDescription>
              Open findings distribution for {activeProject?.name ?? 'selected project'}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {!activeProject ? (
              <EmptyState
                title="No project selected"
                description="Create or select a project to inspect vulnerability severity distribution."
              />
            ) : findingsQuery.isLoading ? (
              <LoadingState label="Loading severity breakdown..." />
            ) : findingsQuery.isError ? (
              <ErrorState
                message={findingsQuery.error.message}
                onRetry={() => void findingsQuery.refetch()}
              />
            ) : !hasChartData ? (
              <EmptyState
                title="No open findings recorded"
                description="Zero open vulnerabilities are currently recorded for this project."
              />
            ) : (
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={severityCounts}
                    margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                  >
                    <XAxis dataKey="severity" stroke="#71717a" fontSize={11} tickLine={false} />
                    <YAxis stroke="#71717a" fontSize={11} allowDecimals={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#18181b',
                        borderColor: '#27272a',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#f4f4f5',
                      }}
                    />
                    <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                      {severityCounts.map((entry) => (
                        <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Scanner Coverage & Status</CardTitle>
            <CardDescription>
              Latest scan stage execution for {activeProject?.name ?? '—'}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {!activeProject ? (
              <EmptyState
                title="No project"
                description="Select a project to view scanner stages."
              />
            ) : scansQuery.isLoading ? (
              <LoadingState label="Loading scanner stages..." />
            ) : !latestScan || latestScan.scannerStages.length === 0 ? (
              <EmptyState
                title="No scanner telemetry yet"
                description="Scanner stage telemetry will appear after the first scan executes."
              />
            ) : (
              <ul className="flex flex-col gap-2.5">
                {latestScan.scannerStages.map((stage) => (
                  <li
                    key={`${stage.scannerName}-${stage.category}`}
                    className="flex items-center justify-between rounded-md border border-zinc-800/80 bg-zinc-950/60 px-3 py-2 text-xs"
                  >
                    <div>
                      <div className="font-medium capitalize text-zinc-200">
                        {stage.scannerName}
                      </div>
                      <div className="text-[11px] text-zinc-500">
                        {stage.category}
                        {stage.scannerVersion ? ` · v${stage.scannerVersion}` : ''}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="tabular-nums text-zinc-400">
                        {stage.findingCount} finding{stage.findingCount === 1 ? '' : 's'}
                      </span>
                      <Badge
                        variant={
                          stage.status === 'COMPLETED'
                            ? 'success'
                            : stage.status === 'FAILED' || stage.status === 'TIMED_OUT'
                              ? 'danger'
                              : 'neutral'
                        }
                      >
                        {stage.status}
                      </Badge>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Projects Overview + Recent Scans */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Projects Overview</CardTitle>
              <CardDescription>Active repositories in {activeOrg.name}</CardDescription>
            </div>
            <Link to="/projects" className="text-xs font-medium text-emerald-400 hover:underline">
              All projects
            </Link>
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
                title="No projects in this organization"
                description="Projects created via the API or upcoming onboarding flow will appear here."
              />
            ) : (
              <ul className="divide-y divide-zinc-800/70">
                {projects.slice(0, 5).map((project) => (
                  <li key={project.id} className="flex items-center justify-between py-2.5">
                    <div className="min-w-0">
                      <button
                        type="button"
                        onClick={() => setSelectedProjectId(project.id)}
                        className="flex items-center gap-2 text-left text-sm font-medium text-zinc-200 hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500"
                      >
                        <FolderGit2 className="h-4 w-4 shrink-0 text-zinc-500" aria-hidden="true" />
                        <span className="truncate">{project.name}</span>
                        {project.id === activeProject?.id ? (
                          <Badge variant="success">Active</Badge>
                        ) : null}
                      </button>
                      <div className="pl-6 text-[11px] text-zinc-500">{project.slug}</div>
                    </div>
                    <Link
                      to="/scans"
                      onClick={() => setSelectedProjectId(project.id)}
                      className="inline-flex items-center gap-1 text-xs text-zinc-400 hover:text-zinc-100"
                    >
                      Scans <ArrowRight className="h-3 w-3" aria-hidden="true" />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Recent Scans</CardTitle>
              <CardDescription>Latest executions for {activeProject?.name ?? '—'}</CardDescription>
            </div>
            <Link to="/scans" className="text-xs font-medium text-emerald-400 hover:underline">
              Scan history
            </Link>
          </CardHeader>
          <CardContent>
            {!activeProject ? (
              <EmptyState
                title="No project selected"
                description="Select a project to inspect scans."
              />
            ) : scansQuery.isLoading ? (
              <LoadingState label="Loading recent scans..." />
            ) : scansQuery.isError ? (
              <ErrorState
                message={scansQuery.error.message}
                onRetry={() => void scansQuery.refetch()}
              />
            ) : scans.length === 0 ? (
              <EmptyState
                title="No scans recorded"
                description="No scans have been queued for this project yet."
              />
            ) : (
              <ul className="divide-y divide-zinc-800/70">
                {scans.map((scan) => (
                  <li key={scan.id} className="flex items-center justify-between gap-3 py-2.5">
                    <div className="min-w-0">
                      <Link
                        to={`/scans/${scan.id}`}
                        className="text-sm font-medium text-zinc-200 hover:text-emerald-300"
                      >
                        {scan.requestedRef}{' '}
                        <span className="font-mono text-xs text-zinc-500">
                          ({formatShortSha(scan.resolvedCommitSha)})
                        </span>
                      </Link>
                      <div className="text-[11px] text-zinc-500">
                        {scan.triggerSource} · {formatDateTime(scan.queuedAt)}
                      </div>
                    </div>
                    <ScanStatusBadge status={scan.status} />
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Recent Findings */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle>Recent Findings</CardTitle>
            <CardDescription>
              Latest persisted findings for {activeProject?.name ?? '—'}
            </CardDescription>
          </div>
          <Link to="/findings" className="text-xs font-medium text-emerald-400 hover:underline">
            Findings explorer
          </Link>
        </CardHeader>
        <CardContent>
          {!activeProject ? (
            <EmptyState
              title="No project selected"
              description="Select a project to inspect vulnerability findings."
            />
          ) : findingsQuery.isLoading ? (
            <LoadingState label="Loading recent findings..." />
          ) : findingsQuery.isError ? (
            <ErrorState
              message={findingsQuery.error.message}
              onRetry={() => void findingsQuery.refetch()}
            />
          ) : findings.length === 0 ? (
            <EmptyState
              title="No findings detected"
              description="No vulnerability findings have been persisted for this project."
              action={
                <div className="inline-flex items-center gap-1.5 text-xs text-emerald-400">
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" /> Clean baseline
                </div>
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-800 text-zinc-400">
                    <th className="pb-2 pr-3 font-medium">Severity</th>
                    <th className="pb-2 pr-3 font-medium">Title</th>
                    <th className="pb-2 pr-3 font-medium">Scanner</th>
                    <th className="pb-2 pr-3 font-medium">Location</th>
                    <th className="pb-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/60">
                  {findings.slice(0, 6).map((finding) => (
                    <tr key={finding.id} className="hover:bg-zinc-900/50">
                      <td className="py-2.5 pr-3">
                        <SeverityBadge severity={finding.severity} />
                      </td>
                      <td className="py-2.5 pr-3 font-medium text-zinc-200">{finding.title}</td>
                      <td className="py-2.5 pr-3 capitalize text-zinc-400">
                        {finding.scannerName}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-zinc-400">
                        {finding.location.filePath}
                        {finding.location.startLine ? `:${finding.location.startLine}` : ''}
                      </td>
                      <td className="py-2.5">
                        <FindingStatusBadge status={finding.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
