import * as React from 'react';
import { ShieldAlert } from 'lucide-react';
import { FindingAiAssistant } from '@/components/findings/FindingAiAssistant';
import {
  FINDING_CATEGORIES,
  FINDING_STATUSES,
  Severity,
  type FindingCategory,
  type FindingStatus,
} from '@vibeshield/types';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import {
  EmptyState,
  ErrorState,
  FindingStatusBadge,
  LoadingState,
  SeverityBadge,
} from '@/components/ui/state-panels';
import { useDebouncedValue } from '@/hooks/use-debounced-value';
import {
  useFindingDetailQuery,
  useFindingsQuery,
  useOrganizationsQuery,
  useProjectsQuery,
  useUpdateFindingStatusMutation,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import { canTriageFindings } from '@/types/api';

const SEVERITIES: Severity[] = [
  Severity.CRITICAL,
  Severity.HIGH,
  Severity.MEDIUM,
  Severity.LOW,
  Severity.INFO,
];

export function FindingsPage() {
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

  const [severity, setSeverity] = React.useState<Severity | ''>('');
  const [category, setCategory] = React.useState<FindingCategory | ''>('');
  const [status, setStatus] = React.useState<FindingStatus | ''>('');
  const [scannerName, setScannerName] = React.useState('');
  const [branch, setBranch] = React.useState('');
  const debouncedScannerName = useDebouncedValue(scannerName, 250);
  const debouncedBranch = useDebouncedValue(branch, 250);
  const [selectedFindingId, setSelectedFindingId] = React.useState<string | null>(null);
  const [triageError, setTriageError] = React.useState<string | null>(null);

  const findingsQuery = useFindingsQuery(activeOrg?.id ?? null, activeProject?.id ?? null, {
    ...(severity ? { severity } : {}),
    ...(category ? { category } : {}),
    ...(status ? { status } : {}),
    ...(debouncedScannerName.trim() ? { scannerName: debouncedScannerName.trim() } : {}),
    ...(debouncedBranch.trim() ? { branch: debouncedBranch.trim() } : {}),
    limit: 25,
  });

  const detailQuery = useFindingDetailQuery(
    activeOrg?.id ?? null,
    activeProject?.id ?? null,
    selectedFindingId
  );

  const triageMutation = useUpdateFindingStatusMutation(
    activeOrg?.id ?? null,
    activeProject?.id ?? null
  );

  const allowTriage = canTriageFindings(activeOrg?.role);
  const findings = findingsQuery.data?.findings ?? [];
  const activeFinding =
    detailQuery.data ?? findings.find((f) => f.id === selectedFindingId) ?? null;

  const handleTriage = async (findingId: string, nextStatus: FindingStatus) => {
    setTriageError(null);
    try {
      await triageMutation.mutateAsync({ findingId, status: nextStatus });
    } catch (err) {
      setTriageError(err instanceof Error ? err.message : 'Failed to update finding status.');
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Findings Explorer</h1>
        <p className="text-xs text-zinc-400">
          {activeProject
            ? `Persisted vulnerability findings for ${activeProject.name}`
            : 'Select a project to explore vulnerability findings'}
        </p>
      </div>

      {/* Filters */}
      <Card>
        <CardContent className="flex flex-wrap items-center gap-3 pt-4">
          <Select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => setSeverity((e.target.value as Severity) || '')}
            className="text-xs"
          >
            <option value="">All severities</option>
            {SEVERITIES.map((sev) => (
              <option key={sev} value={sev}>
                {sev}
              </option>
            ))}
          </Select>

          <Select
            aria-label="Filter by category"
            value={category}
            onChange={(e) => setCategory((e.target.value as FindingCategory) || '')}
            className="text-xs"
          >
            <option value="">All categories</option>
            {FINDING_CATEGORIES.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </Select>

          <Select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => setStatus((e.target.value as FindingStatus) || '')}
            className="text-xs"
          >
            <option value="">All statuses</option>
            {FINDING_STATUSES.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </Select>

          <Input
            aria-label="Filter by scanner"
            value={scannerName}
            onChange={(e) => setScannerName(e.target.value)}
            placeholder="Scanner (semgrep, trivy...)"
            className="w-44 text-xs"
          />

          <Input
            aria-label="Filter by branch"
            value={branch}
            onChange={(e) => setBranch(e.target.value)}
            placeholder="Branch (e.g. main)"
            className="w-36 text-xs"
          />
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Findings List */}
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Findings</CardTitle>
            <CardDescription>
              {findingsQuery.data
                ? `${findingsQuery.data.total} matching finding(s)`
                : 'Select a project to load findings'}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {!activeProject ? (
              <EmptyState
                title="No project selected"
                description="Select a project to explore and triage findings."
              />
            ) : findingsQuery.isLoading ? (
              <LoadingState label="Loading findings..." />
            ) : findingsQuery.isError ? (
              <ErrorState
                message={findingsQuery.error.message}
                onRetry={() => void findingsQuery.refetch()}
              />
            ) : findings.length === 0 ? (
              <EmptyState
                title="No findings match your filters"
                description="Adjust filters or run a new scan to inspect findings."
              />
            ) : (
              <ul className="divide-y divide-zinc-800/70">
                {findings.map((finding) => (
                  <li key={finding.id} className="py-3">
                    <button
                      type="button"
                      onClick={() => setSelectedFindingId(finding.id)}
                      className="flex w-full flex-col gap-1.5 rounded-md p-2 text-left transition-colors hover:bg-zinc-900/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={finding.severity} />
                          <span className="text-sm font-medium text-zinc-100">{finding.title}</span>
                        </div>
                        <FindingStatusBadge status={finding.status} />
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-[11px] text-zinc-400">
                        <span className="capitalize">{finding.scannerName}</span>
                        <span>·</span>
                        <span>{finding.category}</span>
                        <span>·</span>
                        <span className="font-mono">{finding.branchKey}</span>
                        <span>·</span>
                        <span className="font-mono text-zinc-500">
                          {finding.location.filePath}
                          {finding.location.startLine ? `:${finding.location.startLine}` : ''}
                        </span>
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        {/* Finding Detail & Triage Panel */}
        <Card>
          <CardHeader>
            <CardTitle>Finding Details</CardTitle>
            <CardDescription>Evidence & triage controls</CardDescription>
          </CardHeader>
          <CardContent>
            {!activeFinding ? (
              <EmptyState
                title="Select a finding"
                description="Choose a finding from the list to inspect redacted evidence and triage controls."
              />
            ) : (
              <div className="flex flex-col gap-4 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={activeFinding.severity} />
                  <FindingStatusBadge status={activeFinding.status} />
                  <Badge variant="neutral">{activeFinding.category}</Badge>
                </div>

                <div>
                  <h3 className="text-sm font-semibold text-zinc-100">{activeFinding.title}</h3>
                  <p className="mt-1 text-zinc-400">{activeFinding.description}</p>
                </div>

                <div className="rounded-md border border-zinc-800 bg-zinc-950/70 p-3 font-mono text-[11px] text-zinc-300">
                  <div className="text-zinc-500">
                    {activeFinding.location.filePath}
                    {activeFinding.location.startLine ? `:${activeFinding.location.startLine}` : ''}
                  </div>
                  <div className="mt-1.5 break-all">
                    {activeFinding.evidence.redactedExcerpt ?? 'No excerpt recorded.'}
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-2 text-[11px] text-zinc-400">
                  <div>
                    <span className="text-zinc-500">Scanner:</span>{' '}
                    <span className="capitalize text-zinc-200">{activeFinding.scannerName}</span>
                  </div>
                  <div>
                    <span className="text-zinc-500">Rule:</span>{' '}
                    <span className="font-mono text-zinc-200">{activeFinding.ruleId}</span>
                  </div>
                  <div>
                    <span className="text-zinc-500">Branch:</span>{' '}
                    <span className="font-mono text-zinc-200">{activeFinding.branchKey}</span>
                  </div>
                  <div>
                    <span className="text-zinc-500">Last seen:</span>{' '}
                    <span className="text-zinc-200">
                      {formatDateTime(activeFinding.lastDetectedAt)}
                    </span>
                  </div>
                </div>

                {triageError ? <ErrorState title="Triage failed" message={triageError} /> : null}

                {allowTriage ? (
                  <div className="border-t border-zinc-800 pt-3">
                    <div className="mb-2 text-[11px] font-medium text-zinc-300">Triage Status</div>
                    <div className="flex flex-wrap gap-2">
                      {FINDING_STATUSES.map((nextStatus) => (
                        <Button
                          key={nextStatus}
                          size="sm"
                          variant={activeFinding.status === nextStatus ? 'default' : 'outline'}
                          disabled={triageMutation.isPending || activeFinding.status === nextStatus}
                          onClick={() => void handleTriage(activeFinding.id, nextStatus)}
                        >
                          {nextStatus}
                        </Button>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="flex items-center gap-2 rounded-md border border-zinc-800 bg-zinc-950/60 p-2.5 text-[11px] text-zinc-400">
                    <ShieldAlert className="h-4 w-4 shrink-0 text-zinc-500" aria-hidden="true" />
                    Read-only role ({activeOrg?.role}): triage controls require Member or higher.
                  </div>
                )}

                {activeOrg && activeProject ? (
                  <FindingAiAssistant
                    organizationId={activeOrg.id}
                    projectId={activeProject.id}
                    findingId={activeFinding.id}
                    allowTriage={allowTriage}
                  />
                ) : null}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
