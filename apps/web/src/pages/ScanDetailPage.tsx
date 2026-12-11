import { ArrowLeft } from 'lucide-react';
import { Link, useParams } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  ScanStatusBadge,
  SeverityBadge,
} from '@/components/ui/state-panels';
import {
  useOrganizationsQuery,
  useProjectsQuery,
  useScanDetailQuery,
  useScanOccurrencesQuery,
} from '@/hooks/use-security-queries';
import { formatDateTime, formatShortSha } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';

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

  const scanQuery = useScanDetailQuery(activeOrg?.id ?? null, activeProject?.id ?? null, scanId);
  const occurrencesQuery = useScanOccurrencesQuery(
    activeOrg?.id ?? null,
    activeProject?.id ?? null,
    scanId,
    { limit: 50 }
  );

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

  const occurrences = occurrencesQuery.data?.occurrences ?? [];

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Link
          to="/scans"
          className="inline-flex w-fit items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back to Scans
        </Link>
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
            Scan {formatShortSha(scan.id)}
          </h1>
          <ScanStatusBadge status={scan.status} />
        </div>
        <p className="text-xs text-zinc-400">
          Ref <span className="text-zinc-200">{scan.requestedRef}</span> · Commit{' '}
          <span className="font-mono text-zinc-300">{formatShortSha(scan.resolvedCommitSha)}</span>{' '}
          · Queued {formatDateTime(scan.queuedAt)}
        </p>
      </div>

      {scan.failureMessage ? (
        <ErrorState
          title={`Scan failure (${scan.failureCode ?? 'ERROR'})`}
          message={scan.failureMessage}
        />
      ) : null}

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
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Per-Scan Finding Occurrences</CardTitle>
          <CardDescription>
            {occurrencesQuery.data
              ? `${occurrencesQuery.data.total} occurrence(s) detected in this scan`
              : 'Loading occurrences'}
          </CardDescription>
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
