import * as React from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  FolderGit2,
  Plus,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { FINDING_CATEGORIES, Severity } from '@vibeshield/types';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  ScanStatusBadge,
} from '@/components/ui/state-panels';
import {
  useOrganizationSecurityPostureQuery,
  useOrganizationsQuery,
} from '@/hooks/use-security-queries';
import { formatDateTime, formatShortSha } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import { canManageProjects, type OrganizationRiskLevel } from '@/types/api';

const SEVERITY_COLORS: Record<Severity, string> = {
  [Severity.CRITICAL]: '#ef4444',
  [Severity.HIGH]: '#f59e0b',
  [Severity.MEDIUM]: '#38bdf8',
  [Severity.LOW]: '#a1a1aa',
  [Severity.INFO]: '#71717a',
};

const RISK_BADGE_VARIANT: Record<
  OrganizationRiskLevel,
  'danger' | 'warning' | 'info' | 'neutral' | 'success'
> = {
  CRITICAL: 'danger',
  HIGH: 'warning',
  MODERATE: 'info',
  LOW: 'neutral',
  CLEAN: 'success',
};

const CHART_MARGIN = { top: 8, right: 12, left: -16, bottom: 0 };
const CHART_TOOLTIP_STYLE = {
  backgroundColor: '#18181b',
  borderColor: '#27272a',
  borderRadius: '6px',
  fontSize: '12px',
  color: '#f4f4f5',
};
const CHART_BAR_RADIUS: [number, number, number, number] = [4, 4, 0, 0];

function connectionStatusBadge(status: string | null) {
  if (!status) {
    return <Badge variant="neutral">NOT CONNECTED</Badge>;
  }
  if (status === 'CONNECTED') {
    return <Badge variant="success">CONNECTED</Badge>;
  }
  if (status === 'INSTALLATION_SUSPENDED') {
    return <Badge variant="warning">SUSPENDED</Badge>;
  }
  return <Badge variant="danger">{status}</Badge>;
}

export function OverviewPage() {
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const setSelectedProjectId = useAuthStore((s) => s.setSelectedProjectId);

  const orgsQuery = useOrganizationsQuery();
  const organizations = orgsQuery.data ?? [];
  const activeOrg =
    organizations.find((o) => o.id === selectedOrganizationId) ?? organizations[0] ?? null;

  const postureQuery = useOrganizationSecurityPostureQuery(activeOrg?.id ?? null);

  const severityCounts = React.useMemo<Array<{ severity: Severity; count: number }>>(() => {
    const bySeverity = postureQuery.data?.openFindingsBySeverity;
    return [
      { severity: Severity.CRITICAL, count: bySeverity?.[Severity.CRITICAL] ?? 0 },
      { severity: Severity.HIGH, count: bySeverity?.[Severity.HIGH] ?? 0 },
      { severity: Severity.MEDIUM, count: bySeverity?.[Severity.MEDIUM] ?? 0 },
      { severity: Severity.LOW, count: bySeverity?.[Severity.LOW] ?? 0 },
      { severity: Severity.INFO, count: bySeverity?.[Severity.INFO] ?? 0 },
    ];
  }, [postureQuery.data?.openFindingsBySeverity]);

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

  if (postureQuery.isLoading) {
    return <LoadingState label="Aggregating organization security posture..." />;
  }

  if (postureQuery.isError) {
    return (
      <ErrorState
        message={postureQuery.error.message}
        onRetry={() => void postureQuery.refetch()}
      />
    );
  }

  const posture = postureQuery.data;
  if (!posture) {
    return (
      <EmptyState
        title="Security posture unavailable"
        description="Unable to load organization posture metrics."
      />
    );
  }

  const { summary, openFindingsBySeverity, openFindingsByCategory, scanHealth, limits } = posture;

  const hasChartData = severityCounts.some((entry) => entry.count > 0);
  const allowCreateProject = canManageProjects(activeOrg.role);

  return (
    <div className="flex flex-col gap-6">
      {/* Header */}
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
              Organization Security Posture
            </h1>
            <Badge variant={RISK_BADGE_VARIANT[summary.riskLevel]}>{summary.riskLevel} RISK</Badge>
          </div>
          <p className="mt-0.5 text-xs text-zinc-400">
            Organization: <span className="text-zinc-200">{activeOrg.name}</span> · Role:{' '}
            <span className="text-zinc-300">{activeOrg.role}</span> · Metrics reflect current{' '}
            <span className="text-zinc-300">OPEN</span> findings across active repositories
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/projects"
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-900 px-3 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
          >
            <FolderGit2 className="h-3.5 w-3.5 text-zinc-400" aria-hidden="true" />
            Projects
          </Link>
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
            Explore Findings
          </Link>
        </div>
      </div>

      {/* Key Organization Posture Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="pt-4">
            <div className="text-xs text-zinc-400">Active Projects</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-100">
              {summary.totalActiveProjects}
            </div>
            <div className="mt-1 text-[11px] text-zinc-500">
              {summary.connectedRepositoriesCount} with connected repos
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-4">
            <div className="text-xs text-zinc-400">Open Findings (Org)</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-100">
              {summary.totalOpenFindings}
            </div>
            <div className="mt-1 text-[11px] text-zinc-500">
              Active OPEN findings across {activeOrg.slug}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-4">
            <div className="text-xs text-zinc-400">Critical & High Open</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-100">
              {summary.criticalAndHighOpen}
            </div>
            <div className="mt-1 text-[11px] text-zinc-500">
              {openFindingsBySeverity[Severity.CRITICAL]} Critical ·{' '}
              {openFindingsBySeverity[Severity.HIGH]} High
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-4">
            <div className="text-xs text-zinc-400">Scan Health</div>
            <div className="mt-2 flex items-center gap-2">
              {scanHealth.latestScan ? (
                <ScanStatusBadge status={scanHealth.latestScan.status} />
              ) : (
                <Badge variant="neutral">NO SCANS YET</Badge>
              )}
              {scanHealth.projectsWithFailedLatestScan > 0 ? (
                <Badge variant="danger">{scanHealth.projectsWithFailedLatestScan} failed</Badge>
              ) : null}
            </div>
            <div className="mt-1.5 text-[11px] text-zinc-500">
              {scanHealth.latestScan
                ? `Latest queued ${formatDateTime(scanHealth.latestScan.queuedAt)}`
                : 'No scans executed yet'}{' '}
              · {scanHealth.projectsWithOutdatedScan} outdated (&gt;
              {limits.outdatedScanThresholdDays}d or unscanned)
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Severity Distribution + Category Breakdown */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Open Findings by Severity</CardTitle>
            <CardDescription>
              Current OPEN vulnerability distribution across {activeOrg.name}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {!hasChartData ? (
              <EmptyState
                title="No open findings recorded"
                description="Zero open vulnerabilities are currently recorded across this organization."
                action={
                  <div className="inline-flex items-center gap-1.5 text-xs text-emerald-400">
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" /> Clean organization
                    baseline
                  </div>
                }
              />
            ) : (
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityCounts} margin={CHART_MARGIN}>
                    <XAxis dataKey="severity" stroke="#71717a" fontSize={11} tickLine={false} />
                    <YAxis stroke="#71717a" fontSize={11} allowDecimals={false} tickLine={false} />
                    <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                    <Bar dataKey="count" radius={CHART_BAR_RADIUS} isAnimationActive={false}>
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
            <CardTitle>Open Findings by Category</CardTitle>
            <CardDescription>Breakdown across security analysis domains</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-2.5">
              {FINDING_CATEGORIES.map((category) => (
                <li
                  key={category}
                  className="flex items-center justify-between rounded-md border border-zinc-800/80 bg-zinc-950/60 px-3 py-2.5 text-xs"
                >
                  <span className="font-medium text-zinc-200">{category}</span>
                  <span className="font-semibold tabular-nums text-zinc-100">
                    {openFindingsByCategory[category] ?? 0}
                  </span>
                </li>
              ))}
            </ul>
            <div className="mt-4 rounded-md border border-zinc-800/70 bg-zinc-950/40 px-3 py-2 text-[11px] text-zinc-400">
              <div>
                Scanned projects:{' '}
                <span className="text-zinc-200">{summary.scannedProjectsCount}</span> /{' '}
                {summary.totalActiveProjects}
              </div>
              <div className="mt-0.5">
                Unscanned projects:{' '}
                <span className="text-zinc-200">{scanHealth.projectsWithNoScans}</span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Project Security Posture Table + Recent Scan Activity */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Project Security Posture</CardTitle>
              <CardDescription>
                Repository status, latest scan health, and open findings per active project
                {limits.projectsTruncated
                  ? ` (showing latest ${limits.maxProjectsEvaluated} of ${summary.totalActiveProjects})`
                  : ''}
              </CardDescription>
            </div>
            <Link to="/projects" className="text-xs font-medium text-emerald-400 hover:underline">
              All projects
            </Link>
          </CardHeader>
          <CardContent>
            {posture.projects.length === 0 ? (
              <EmptyState
                title="No active projects in this organization"
                description="Create a project and connect a GitHub repository to start scanning."
                action={
                  allowCreateProject ? (
                    <Link
                      to="/projects/new"
                      className="inline-flex h-8 items-center gap-1.5 rounded-md bg-emerald-600 px-3 text-xs font-medium text-zinc-950 hover:bg-emerald-500"
                    >
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      Create Project
                    </Link>
                  ) : undefined
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-zinc-800 text-zinc-400">
                      <th className="pb-2 pr-3 font-medium">Project</th>
                      <th className="pb-2 pr-3 font-medium">Repository</th>
                      <th className="pb-2 pr-3 font-medium">Latest Scan</th>
                      <th className="pb-2 pr-3 font-medium">Open Findings</th>
                      <th className="pb-2 text-right font-medium">Links</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {posture.projects.map((proj) => (
                      <tr key={proj.projectId} className="hover:bg-zinc-900/50">
                        <td className="py-2.5 pr-3">
                          <Link
                            to={`/projects/${proj.projectId}`}
                            onClick={() => setSelectedProjectId(proj.projectId)}
                            className="font-medium text-zinc-100 hover:text-emerald-300"
                          >
                            {proj.name}
                          </Link>
                          <div className="text-[11px] text-zinc-500">{proj.slug}</div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <div className="flex flex-col gap-1">
                            <span className="font-mono text-[11px] text-zinc-300">
                              {proj.repositoryFullName ?? 'Unlinked'}
                            </span>
                            <div>{connectionStatusBadge(proj.effectiveConnectionStatus)}</div>
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          {proj.latestScan ? (
                            <div className="flex flex-col gap-1">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <Link
                                  to={`/scans/${proj.latestScan.id}`}
                                  onClick={() => setSelectedProjectId(proj.projectId)}
                                >
                                  <ScanStatusBadge status={proj.latestScan.status} />
                                </Link>
                                {proj.isScanOutdated ? (
                                  <Badge variant="warning">OUTDATED</Badge>
                                ) : null}
                              </div>
                              <span className="text-[11px] text-zinc-500">
                                {formatDateTime(
                                  proj.latestScan.completedAt ??
                                    proj.latestScan.failedAt ??
                                    proj.latestScan.queuedAt
                                )}
                              </span>
                            </div>
                          ) : (
                            <div className="flex items-center gap-1.5 text-[11px] text-amber-300">
                              <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                              No scans yet
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 tabular-nums">
                          <div className="font-semibold text-zinc-100">
                            {proj.openFindings.total} open
                          </div>
                          <div className="text-[11px] text-zinc-400">
                            {proj.openFindings.critical}C · {proj.openFindings.high}H ·{' '}
                            {proj.openFindings.medium}M
                          </div>
                        </td>
                        <td className="py-2.5 text-right">
                          <div className="inline-flex items-center gap-2">
                            <Link
                              to="/scans"
                              onClick={() => setSelectedProjectId(proj.projectId)}
                              className="text-zinc-400 hover:text-zinc-100"
                            >
                              Scans
                            </Link>
                            <Link
                              to="/findings"
                              onClick={() => setSelectedProjectId(proj.projectId)}
                              className="inline-flex items-center gap-0.5 text-emerald-400 hover:underline"
                            >
                              Findings <ArrowRight className="h-3 w-3" aria-hidden="true" />
                            </Link>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Recent Scan Activity</CardTitle>
              <CardDescription>Latest executions across {activeOrg.name}</CardDescription>
            </div>
            <Link to="/scans" className="text-xs font-medium text-emerald-400 hover:underline">
              Scan history
            </Link>
          </CardHeader>
          <CardContent>
            {posture.recentScans.length === 0 ? (
              <EmptyState
                title="No scans recorded"
                description="No scans have been queued in this organization yet."
              />
            ) : (
              <ul className="divide-y divide-zinc-800/70">
                {posture.recentScans.map((scan) => (
                  <li key={scan.id} className="flex items-center justify-between gap-3 py-2.5">
                    <div className="min-w-0">
                      <Link
                        to={`/scans/${scan.id}`}
                        onClick={() => setSelectedProjectId(scan.projectId)}
                        className="block truncate text-xs font-medium text-zinc-200 hover:text-emerald-300"
                      >
                        {scan.projectName} · {scan.requestedRef}{' '}
                        <span className="font-mono text-[11px] text-zinc-500">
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
    </div>
  );
}
