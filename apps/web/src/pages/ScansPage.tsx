import * as React from 'react';
import { Activity, Play, XCircle } from 'lucide-react';
import { Link } from 'react-router-dom';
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
  useCancelScanMutation,
  useOrganizationsQuery,
  useProjectsQuery,
  useScansQuery,
  useTriggerScanMutation,
} from '@/hooks/use-security-queries';
import { formatDateTime, formatShortSha } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import { canTriggerScans } from '@/types/api';

export function ScansPage() {
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const selectedProjectId = useAuthStore((s) => s.selectedProjectId);

  const orgsQuery = useOrganizationsQuery();
  const activeOrg =
    (orgsQuery.data ?? []).find((o) => o.id === selectedOrganizationId) ??
    orgsQuery.data?.[0] ??
    null;

  const projectsQuery = useProjectsQuery(activeOrg?.id ?? null, { limit: 50, archived: 'false' });
  const activeProject =
    (projectsQuery.data?.projects ?? []).find((p) => p.id === selectedProjectId) ??
    projectsQuery.data?.projects[0] ??
    null;

  const [requestedRef, setRequestedRef] = React.useState('main');
  const [actionError, setActionError] = React.useState<string | null>(null);

  const scansQuery = useScansQuery(activeOrg?.id ?? null, activeProject?.id ?? null, { limit: 25 });
  const triggerMutation = useTriggerScanMutation(activeOrg?.id ?? null, activeProject?.id ?? null);
  const cancelMutation = useCancelScanMutation(activeOrg?.id ?? null, activeProject?.id ?? null);

  const allowTrigger = canTriggerScans(activeOrg?.role);

  const handleTrigger = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionError(null);
    try {
      await triggerMutation.mutateAsync(requestedRef.trim() || 'main');
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to queue scan.');
    }
  };

  const handleCancel = async (scanId: string) => {
    setActionError(null);
    try {
      await cancelMutation.mutateAsync(scanId);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to cancel scan.');
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Scan History</h1>
          <p className="text-xs text-zinc-400">
            {activeProject
              ? `Security scan executions for ${activeProject.name}`
              : 'Select a project to inspect scan history'}
          </p>
        </div>

        {activeProject && allowTrigger ? (
          <form onSubmit={(e) => void handleTrigger(e)} className="flex items-center gap-2">
            <Input
              aria-label="Branch or git ref"
              value={requestedRef}
              onChange={(e) => setRequestedRef(e.target.value)}
              placeholder="main"
              className="h-8 w-36 text-xs"
            />
            <Button type="submit" size="sm" disabled={triggerMutation.isPending}>
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              {triggerMutation.isPending ? 'Queueing...' : 'Run Scan'}
            </Button>
          </form>
        ) : null}
      </div>

      {actionError ? <ErrorState title="Scan action failed" message={actionError} /> : null}

      <Card>
        <CardHeader>
          <CardTitle>Executions</CardTitle>
          <CardDescription>
            {scansQuery.data ? `${scansQuery.data.total} total scan(s)` : 'Recent scan runs'}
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
          ) : (scansQuery.data?.scans ?? []).length === 0 ? (
            <EmptyState
              title="No scans recorded"
              description="Trigger a scan to analyze this repository with Semgrep, Gitleaks, Trivy, and OSV."
            />
          ) : (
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
                  {scansQuery.data!.scans.map((scan) => (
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
                          {formatShortSha(scan.resolvedCommitSha)}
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
                          {scan.isActive && allowTrigger ? (
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => void handleCancel(scan.id)}
                              disabled={cancelMutation.isPending}
                              className="h-7 px-2 text-[11px] text-red-300 hover:text-red-200"
                            >
                              <XCircle className="h-3 w-3" aria-hidden="true" />
                              Cancel
                            </Button>
                          ) : null}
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
    </div>
  );
}
