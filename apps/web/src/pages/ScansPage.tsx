import * as React from 'react';
import { Activity, Loader2, Search, XCircle } from 'lucide-react';
import { Link } from 'react-router-dom';
import {
  isTerminalScanLifecycleStatus,
  SCAN_LIFECYCLE_STATUSES,
  SCAN_TRIGGER_SOURCES,
  type ScanLifecycleStatus,
  type ScanTriggerSource,
} from '@vibeshield/types';
import { TriggerScanForm } from '@/components/scans/TriggerScanForm';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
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
  useCancelScanMutation,
  useOrganizationsQuery,
  useProjectsQuery,
  useScansQuery,
} from '@/hooks/use-security-queries';
import { ApiClientError } from '@/lib/api-client';
import { formatDateTime, formatShortSha } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import { canTriggerScans } from '@/types/api';

export function ScansPage() {
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const selectedProjectId = useAuthStore((s) => s.selectedProjectId);
  const setSelectedProjectId = useAuthStore((s) => s.setSelectedProjectId);

  const orgsQuery = useOrganizationsQuery();
  const activeOrg =
    (orgsQuery.data ?? []).find((o) => o.id === selectedOrganizationId) ??
    orgsQuery.data?.[0] ??
    null;

  const projectsQuery = useProjectsQuery(activeOrg?.id ?? null, { limit: 50, archived: 'false' });
  const projects = projectsQuery.data?.projects ?? [];
  const activeProject = projects.find((p) => p.id === selectedProjectId) ?? projects[0] ?? null;

  const [page, setPage] = React.useState(1);
  const [statusFilter, setStatusFilter] = React.useState<ScanLifecycleStatus | ''>('');
  const [triggerFilter, setTriggerFilter] = React.useState<ScanTriggerSource | ''>('');
  const [searchTerm, setSearchTerm] = React.useState('');
  const [confirmCancelId, setConfirmCancelId] = React.useState<string | null>(null);
  const [actionError, setActionError] = React.useState<string | null>(null);
  const [actionNotice, setActionNotice] = React.useState<string | null>(null);

  const scansQuery = useScansQuery(activeOrg?.id ?? null, activeProject?.id ?? null, {
    page,
    limit: 20,
    ...(statusFilter ? { status: statusFilter } : {}),
    ...(triggerFilter ? { triggerSource: triggerFilter } : {}),
  });

  const cancelMutation = useCancelScanMutation(activeOrg?.id ?? null, activeProject?.id ?? null);
  const allowTrigger = canTriggerScans(activeOrg?.role);

  const scans = scansQuery.data?.scans ?? [];
  const pagination = scansQuery.data?.pagination;
  const hasActiveScans = scans.some((s) => !isTerminalScanLifecycleStatus(s.status));

  const visibleScans = React.useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return scans;
    return scans.filter(
      (scan) =>
        scan.id.toLowerCase().includes(q) ||
        scan.requestedRef.toLowerCase().includes(q) ||
        (scan.resolvedCommitSha ?? '').toLowerCase().includes(q)
    );
  }, [scans, searchTerm]);

  const handleConfirmCancel = async (scanId: string) => {
    setActionError(null);
    setActionNotice(null);
    try {
      await cancelMutation.mutateAsync(scanId);
      setConfirmCancelId(null);
      setActionNotice('Scan cancellation submitted.');
    } catch (err) {
      setConfirmCancelId(null);
      if (err instanceof ApiClientError && err.status === 409) {
        setActionNotice('Scan already reached a terminal state before cancellation.');
      } else {
        setActionError(err instanceof Error ? err.message : 'Failed to cancel scan.');
      }
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Scan History</h1>
            {hasActiveScans ? (
              <Badge variant="info">
                <Loader2 className="mr-1 h-3 w-3 animate-spin" aria-hidden="true" />
                Live polling
              </Badge>
            ) : null}
          </div>
          <p className="text-xs text-zinc-400">
            {activeProject
              ? `Security scan executions for ${activeProject.name}`
              : 'Select a project to inspect scan history'}
          </p>
        </div>

        {activeOrg && activeProject && allowTrigger ? (
          <TriggerScanForm
            organizationId={activeOrg.id}
            projectId={activeProject.id}
            compact
            onScanCreated={(scan) => {
              setPage(1);
              setActionError(null);
              setActionNotice(`Scan queued for ref "${scan.requestedRef}".`);
            }}
          />
        ) : null}
      </div>

      {actionError ? <ErrorState title="Scan action failed" message={actionError} /> : null}
      {actionNotice ? (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {actionNotice}
        </div>
      ) : null}

      {/* Filters */}
      <Card>
        <CardContent className="flex flex-wrap items-center gap-3 pt-4">
          {projects.length > 0 ? (
            <Select
              aria-label="Filter by project"
              value={activeProject?.id ?? ''}
              onChange={(e) => {
                setSelectedProjectId(e.target.value || null);
                setPage(1);
              }}
              className="text-xs"
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </Select>
          ) : null}

          <Select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter((e.target.value as ScanLifecycleStatus) || '');
              setPage(1);
            }}
            className="text-xs"
          >
            <option value="">All statuses</option>
            {SCAN_LIFECYCLE_STATUSES.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </Select>

          <Select
            aria-label="Filter by trigger source"
            value={triggerFilter}
            onChange={(e) => {
              setTriggerFilter((e.target.value as ScanTriggerSource) || '');
              setPage(1);
            }}
            className="text-xs"
          >
            <option value="">All triggers</option>
            {SCAN_TRIGGER_SOURCES.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </Select>

          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-zinc-500"
              aria-hidden="true"
            />
            <Input
              aria-label="Search scan ID or ref"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search ref, SHA, or scan ID..."
              className="w-52 pl-8 text-xs"
            />
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Executions</CardTitle>
          <CardDescription>
            {pagination ? `${pagination.total} total scan(s)` : 'Recent scan runs'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {!activeProject ? (
            <EmptyState
              title="No project selected"
              description="Select a project from the top bar or Projects page to view scans."
            />
          ) : scansQuery.isLoading ? (
            <LoadingState label="Loading scans..." />
          ) : scansQuery.isError ? (
            <ErrorState
              message={scansQuery.error.message}
              onRetry={() => void scansQuery.refetch()}
            />
          ) : visibleScans.length === 0 ? (
            <EmptyState
              title="No scans match your filters"
              description="Trigger a scan or clear filters to inspect executions."
            />
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-zinc-800 text-zinc-400">
                      <th className="pb-2 pr-3 font-medium">Status</th>
                      <th className="pb-2 pr-3 font-medium">Ref / Commit</th>
                      <th className="pb-2 pr-3 font-medium">Trigger</th>
                      <th className="pb-2 pr-3 font-medium">Findings</th>
                      <th className="pb-2 pr-3 font-medium">Queued</th>
                      <th className="pb-2 text-right font-medium">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/70">
                    {visibleScans.map((scan) => (
                      <tr key={scan.id} className="hover:bg-zinc-900/50">
                        <td className="py-3 pr-3">
                          <ScanStatusBadge status={scan.status} />
                        </td>
                        <td className="py-3 pr-3">
                          <Link
                            to={`/scans/${scan.id}`}
                            className="font-medium text-zinc-100 hover:text-emerald-300"
                          >
                            {scan.requestedRef}
                          </Link>
                          <div className="font-mono text-[11px] text-zinc-500">
                            {formatShortSha(scan.resolvedCommitSha)} · #{formatShortSha(scan.id)}
                          </div>
                        </td>
                        <td className="py-3 pr-3 text-zinc-400">{scan.triggerSource}</td>
                        <td className="py-3 pr-3 tabular-nums text-zinc-300">
                          {scan.findingSummary ? scan.findingSummary.totalFindings : '—'}
                        </td>
                        <td className="py-3 pr-3 text-zinc-400">{formatDateTime(scan.queuedAt)}</td>
                        <td className="py-3 text-right">
                          <div className="inline-flex items-center gap-2">
                            <Link
                              to={`/scans/${scan.id}`}
                              className="inline-flex h-7 items-center gap-1 rounded border border-zinc-800 px-2.5 text-[11px] text-zinc-200 hover:bg-zinc-800"
                            >
                              <Activity className="h-3 w-3" aria-hidden="true" />
                              Details
                            </Link>
                            {!isTerminalScanLifecycleStatus(scan.status) && allowTrigger ? (
                              confirmCancelId === scan.id ? (
                                <div className="inline-flex items-center gap-1">
                                  <Button
                                    variant="destructive"
                                    size="sm"
                                    onClick={() => void handleConfirmCancel(scan.id)}
                                    disabled={cancelMutation.isPending}
                                    className="h-7 px-2 text-[11px]"
                                  >
                                    Confirm Cancel
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => setConfirmCancelId(null)}
                                    className="h-7 px-2 text-[11px]"
                                  >
                                    Keep
                                  </Button>
                                </div>
                              ) : (
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  onClick={() => setConfirmCancelId(scan.id)}
                                  className="h-7 px-2 text-[11px] text-red-300 hover:text-red-200"
                                >
                                  <XCircle className="h-3 w-3" aria-hidden="true" />
                                  Cancel
                                </Button>
                              )
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {pagination && pagination.totalPages > 1 ? (
                <div className="mt-4 flex items-center justify-between border-t border-zinc-800/70 pt-3 text-xs text-zinc-400">
                  <span>
                    Page {pagination.page} of {pagination.totalPages}
                  </span>
                  <div className="flex gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      Previous
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page >= pagination.totalPages}
                      onClick={() => setPage((p) => p + 1)}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              ) : null}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
