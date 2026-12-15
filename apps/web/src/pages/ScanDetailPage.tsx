import * as React from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, GitBranch, Loader2, ShieldAlert, XCircle } from 'lucide-react';
import { Link, useParams } from 'react-router-dom';
import {
  FINDING_CATEGORIES,
  isTerminalScanLifecycleStatus,
  Severity,
  type FindingCategory,
} from '@vibeshield/types';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Select } from '@/components/ui/select';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  ScanStatusBadge,
  SeverityBadge,
} from '@/components/ui/state-panels';
import {
  useCancelScanMutation,
  useOrganizationsQuery,
  useProjectDetailQuery,
  useProjectRepositoryQuery,
  useProjectsQuery,
  useScanDetailQuery,
  useScanOccurrencesQuery,
} from '@/hooks/use-security-queries';
import { ApiClientError } from '@/lib/api-client';
import { formatDateTime, formatShortSha } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import { canTriggerScans } from '@/types/api';

const SEVERITIES: Severity[] = [
  Severity.CRITICAL,
  Severity.HIGH,
  Severity.MEDIUM,
  Severity.LOW,
  Severity.INFO,
];

export function ScanDetailPage() {
  const { scanId = '' } = useParams<{ scanId: string }>();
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

  const projectQuery = useProjectDetailQuery(activeOrg?.id ?? null, activeProject?.id ?? null);
  const repoQuery = useProjectRepositoryQuery(activeOrg?.id ?? null, activeProject?.id ?? null);
  const scanQuery = useScanDetailQuery(activeOrg?.id ?? null, activeProject?.id ?? null, scanId);

  const [occSeverity, setOccSeverity] = React.useState<Severity | ''>('');
  const [occCategory, setOccCategory] = React.useState<FindingCategory | ''>('');
  const [confirmCancel, setConfirmCancel] = React.useState(false);
  const [cancelNotice, setCancelNotice] = React.useState<string | null>(null);
  const [cancelError, setCancelError] = React.useState<string | null>(null);

  const occurrencesQuery = useScanOccurrencesQuery(
    activeOrg?.id ?? null,
    activeProject?.id ?? null,
    scanId,
    {
      ...(occSeverity ? { severity: occSeverity } : {}),
      ...(occCategory ? { category: occCategory } : {}),
      limit: 50,
    }
  );

  const cancelMutation = useCancelScanMutation(activeOrg?.id ?? null, activeProject?.id ?? null);
  const queryClient = useQueryClient();
  const prevScanStatusRef = React.useRef<string | undefined>(undefined);
  const allowCancel = canTriggerScans(activeOrg?.role);

  React.useEffect(() => {
    const currentStatus = scanQuery.data?.status;
    const prevStatus = prevScanStatusRef.current;
    prevScanStatusRef.current = currentStatus;
    if (
      prevStatus &&
      !isTerminalScanLifecycleStatus(prevStatus as never) &&
      currentStatus &&
      isTerminalScanLifecycleStatus(currentStatus)
    ) {
      void queryClient.invalidateQueries({
        queryKey: ['scan-occurrences', activeOrg?.id ?? null, activeProject?.id ?? null, scanId],
      });
      void queryClient.invalidateQueries({
        queryKey: ['findings', activeOrg?.id ?? null, activeProject?.id ?? null],
      });
    }
  }, [activeOrg?.id, activeProject?.id, queryClient, scanId, scanQuery.data?.status]);

  if (orgsQuery.isError) {
    return (
      <ErrorState message={orgsQuery.error.message} onRetry={() => void orgsQuery.refetch()} />
    );
  }

  if (scanQuery.isLoading) {
    return <LoadingState label="Loading scan details..." />;
  }

  if (scanQuery.isError) {
    return (
      <ErrorState message={scanQuery.error.message} onRetry={() => void scanQuery.refetch()} />
    );
  }

  const scan = scanQuery.data;
  if (!scan) {
    return (
      <EmptyState
        title="Scan not found"
        description="The requested scan could not be loaded for the selected project."
      />
    );
  }

  const isTerminal = isTerminalScanLifecycleStatus(scan.status);
  const occurrences = occurrencesQuery.data?.occurrences ?? [];

  const handleCancel = async () => {
    setCancelError(null);
    setCancelNotice(null);
    try {
      await cancelMutation.mutateAsync(scan.id);
      setConfirmCancel(false);
      setCancelNotice('Cancellation request submitted.');
    } catch (err) {
      setConfirmCancel(false);
      if (err instanceof ApiClientError && err.status === 409) {
        setCancelNotice('Scan reached a terminal state before cancellation could be applied.');
      } else {
        setCancelError(err instanceof Error ? err.message : 'Failed to cancel scan.');
      }
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Link
          to="/scans"
          className="inline-flex w-fit items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back to Scans
        </Link>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
              Scan {formatShortSha(scan.id)}
            </h1>
            <ScanStatusBadge status={scan.status} />
            {!isTerminal ? (
              <Badge variant="info">
                <Loader2 className="mr-1 h-3 w-3 animate-spin" aria-hidden="true" />
                Live updates
              </Badge>
            ) : null}
          </div>

          <div className="flex items-center gap-2">
            <Link
              to="/findings"
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-900 px-3 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
            >
              <ShieldAlert className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              Project Findings
            </Link>

            {!isTerminal && allowCancel ? (
              confirmCancel ? (
                <div className="flex items-center gap-1.5">
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={() => void handleCancel()}
                    disabled={cancelMutation.isPending}
                  >
                    Confirm Cancel
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => setConfirmCancel(false)}>
                    Keep Running
                  </Button>
                </div>
              ) : (
                <Button variant="outline" size="sm" onClick={() => setConfirmCancel(true)}>
                  <XCircle className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
                  Cancel Scan
                </Button>
              )
            ) : null}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
          {projectQuery.data ? (
            <Link
              to={`/projects/${projectQuery.data.id}`}
              className="text-zinc-200 hover:underline"
            >
              {projectQuery.data.name}
            </Link>
          ) : null}
          {repoQuery.data ? (
            <>
              <span>·</span>
              <span className="inline-flex items-center gap-1 text-zinc-300">
                <GitBranch className="h-3 w-3 text-zinc-500" aria-hidden="true" />
                {repoQuery.data.fullName}
              </span>
            </>
          ) : null}
          <span>·</span>
          <span>
            Ref <span className="font-mono text-zinc-200">{scan.requestedRef}</span>
          </span>
          <span>·</span>
          <span>
            Commit{' '}
            <span className="font-mono text-zinc-300">
              {formatShortSha(scan.resolvedCommitSha)}
            </span>
          </span>
          <span>·</span>
          <span>
            Attempt {scan.attemptCount}/{scan.maxAttempts}
          </span>
        </div>
      </div>

      {cancelError ? <ErrorState title="Cancellation failed" message={cancelError} /> : null}
      {scan.policySnapshot ? (
        <div className="rounded-md border border-zinc-800 bg-zinc-900/50 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-zinc-200">
              Policy &amp; Security Gate (v{scan.policySnapshot.organizationPolicyVersion},{' '}
              {scan.policySnapshot.enforcementMode})
            </span>
            <Badge
              variant={
                scan.policySnapshot.evaluationStatus === 'COMPLIANT'
                  ? 'success'
                  : scan.policySnapshot.evaluationStatus === 'WARNING'
                    ? 'warning'
                    : 'danger'
              }
            >
              {scan.policySnapshot.evaluationStatus}
            </Badge>
          </div>
          {scan.policySnapshot.violations.length > 0 ? (
            <ul className="mt-2 space-y-1 text-zinc-300">
              {scan.policySnapshot.violations.map((v, idx) => (
                <li key={`${v.code}-${idx}`}>
                  <span className="font-mono text-amber-300">{v.code}</span>: {v.message}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
      {cancelNotice ? (
        <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          {cancelNotice}
        </div>
      ) : null}

      {scan.failureMessage ? (
        <ErrorState
          title={`Scan failure (${scan.failureCode ?? 'ERROR'})`}
          message={scan.failureMessage}
        />
      ) : null}

      {/* Lifecycle Timestamps + Summary */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="pt-4 text-xs">
            <div className="text-zinc-400">Queued At</div>
            <div className="mt-1 font-medium text-zinc-100">{formatDateTime(scan.queuedAt)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 text-xs">
            <div className="text-zinc-400">Started At</div>
            <div className="mt-1 font-medium text-zinc-100">{formatDateTime(scan.startedAt)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 text-xs">
            <div className="text-zinc-400">
              {scan.failedAt ? 'Failed At' : scan.cancelledAt ? 'Cancelled At' : 'Completed At'}
            </div>
            <div className="mt-1 font-medium text-zinc-100">
              {formatDateTime(scan.completedAt ?? scan.failedAt ?? scan.cancelledAt)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 text-xs">
            <div className="text-zinc-400">Findings Summary</div>
            <div className="mt-1 font-medium text-zinc-100">
              {scan.findingSummary
                ? `${scan.findingSummary.totalFindings} total (${scan.findingSummary.criticalCount}C / ${scan.findingSummary.highCount}H / ${scan.findingSummary.mediumCount}M)`
                : 'Pending completion'}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Scanner Stages</CardTitle>
          <CardDescription>Execution status per security analyzer</CardDescription>
        </CardHeader>
        <CardContent>
          {scan.scannerStages.length === 0 ? (
            <EmptyState
              title="No scanner stages recorded"
              description="Stage telemetry is populated once scanner execution begins."
            />
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {scan.scannerStages.map((stage) => (
                <div
                  key={`${stage.scannerName}-${stage.category}`}
                  className="rounded-md border border-zinc-800 bg-zinc-950/60 p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold capitalize text-zinc-100">
                      {stage.scannerName}
                    </span>
                    <Badge
                      variant={
                        stage.status === 'COMPLETED'
                          ? 'success'
                          : stage.status === 'FAILED' || stage.status === 'TIMED_OUT'
                            ? 'danger'
                            : stage.status === 'RUNNING'
                              ? 'info'
                              : 'neutral'
                      }
                    >
                      {stage.status}
                    </Badge>
                  </div>
                  <div className="mt-1 text-[11px] text-zinc-400">
                    {stage.category}
                    {stage.scannerVersion ? ` · v${stage.scannerVersion}` : ''}
                  </div>
                  <div className="mt-2 tabular-nums text-zinc-300">
                    {stage.findingCount} finding{stage.findingCount === 1 ? '' : 's'}
                  </div>
                  {stage.failureCode ? (
                    <div className="mt-1 font-mono text-[10px] text-red-400">
                      {stage.failureCode}
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Per-Scan Finding Occurrences</CardTitle>
            <CardDescription>
              {occurrencesQuery.data
                ? `${occurrencesQuery.data.total} immutable occurrence(s) recorded for this scan`
                : 'Loading occurrences'}
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Select
              aria-label="Filter occurrences by severity"
              value={occSeverity}
              onChange={(e) => setOccSeverity((e.target.value as Severity) || '')}
              className="h-8 text-xs"
            >
              <option value="">All severities</option>
              {SEVERITIES.map((sev) => (
                <option key={sev} value={sev}>
                  {sev}
                </option>
              ))}
            </Select>
            <Select
              aria-label="Filter occurrences by category"
              value={occCategory}
              onChange={(e) => setOccCategory((e.target.value as FindingCategory) || '')}
              className="h-8 text-xs"
            >
              <option value="">All categories</option>
              {FINDING_CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          {occurrencesQuery.isLoading ? (
            <LoadingState label="Loading scan occurrences..." />
          ) : occurrencesQuery.isError ? (
            <ErrorState
              message={occurrencesQuery.error.message}
              onRetry={() => void occurrencesQuery.refetch()}
            />
          ) : occurrences.length === 0 ? (
            <EmptyState
              title="No findings in this scan"
              description="No vulnerability occurrences were recorded for this scan execution."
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
                    <th className="pb-2 font-medium">Evidence Excerpt</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/70">
                  {occurrences.map((occ) => (
                    <tr key={occ.id} className="hover:bg-zinc-900/50">
                      <td className="py-2.5 pr-3">
                        <SeverityBadge severity={occ.severity} />
                      </td>
                      <td className="py-2.5 pr-3 font-medium text-zinc-200">{occ.title}</td>
                      <td className="py-2.5 pr-3 capitalize text-zinc-400">{occ.scannerName}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-zinc-400">
                        {occ.location.filePath}
                        {occ.location.startLine ? `:${occ.location.startLine}` : ''}
                      </td>
                      <td className="py-2.5 font-mono text-[11px] text-zinc-400">
                        {occ.evidence.redactedExcerpt ?? '—'}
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
