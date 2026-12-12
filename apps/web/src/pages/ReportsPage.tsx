import * as React from 'react';
import { Download, FileSpreadsheet, FileText, FileJson } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { EmptyState, ErrorState, LoadingState } from '@/components/ui/state-panels';
import {
  useGenerateReportMutation,
  useOrganizationsQuery,
  useProjectsQuery,
  useReportHistoryQuery,
  useReportTypesQuery,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import { downloadSecurityReport } from '@/services/security.service';
import { useAuthStore } from '@/stores/auth-store';
import type { PolicyScannerName, ReportFormat, ReportType } from '@/types/api';
import { Severity } from '@vibeshield/types';

function formatIcon(format: ReportFormat) {
  if (format === 'PDF') return <FileText className="mr-1 h-3.5 w-3.5" aria-hidden="true" />;
  if (format === 'CSV') return <FileSpreadsheet className="mr-1 h-3.5 w-3.5" aria-hidden="true" />;
  return <FileJson className="mr-1 h-3.5 w-3.5" aria-hidden="true" />;
}

export function ReportsPage() {
  const accessToken = useAuthStore((s) => s.accessToken);
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const orgsQuery = useOrganizationsQuery();
  const activeOrg =
    (orgsQuery.data ?? []).find((o) => o.id === selectedOrganizationId) ??
    orgsQuery.data?.[0] ??
    null;

  const orgId = activeOrg?.id ?? null;
  const projectsQuery = useProjectsQuery(orgId, { limit: 50, archived: 'false' });
  const typesQuery = useReportTypesQuery(orgId);
  const historyQuery = useReportHistoryQuery(orgId, { page: 1, limit: 20 });
  const generateMutation = useGenerateReportMutation(orgId);

  const [reportType, setReportType] = React.useState<ReportType>('ORGANIZATION_POSTURE');
  const [format, setFormat] = React.useState<ReportFormat>('PDF');
  const [projectId, setProjectId] = React.useState('');
  const [scanId, setScanId] = React.useState('');
  const [branch, setBranch] = React.useState('');
  const [severity, setSeverity] = React.useState<Severity | ''>('');
  const [scanner, setScanner] = React.useState<PolicyScannerName | ''>('');
  const [fromDate, setFromDate] = React.useState('');
  const [toDate, setToDate] = React.useState('');
  const [actionErr, setActionErr] = React.useState<string | null>(null);
  const [actionMsg, setActionMsg] = React.useState<string | null>(null);
  const [downloadingId, setDownloadingId] = React.useState<string | null>(null);

  const projects = projectsQuery.data?.projects ?? [];
  const reportTypes = Array.isArray(typesQuery.data) ? typesQuery.data : [];
  const history = Array.isArray(historyQuery.data?.reports) ? historyQuery.data.reports : [];

  const handleGenerate = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setActionErr(null);
    setActionMsg(null);
    try {
      const created = await generateMutation.mutateAsync({
        reportType,
        format,
        ...(projectId ? { projectId } : {}),
        ...(scanId.trim() ? { scanId: scanId.trim() } : {}),
        ...(branch.trim() ? { branch: branch.trim() } : {}),
        ...(severity ? { severity } : {}),
        ...(scanner ? { scanner } : {}),
        ...(fromDate ? { fromDate: new Date(fromDate).toISOString() } : {}),
        ...(toDate ? { toDate: new Date(`${toDate}T23:59:59.999Z`).toISOString() } : {}),
      });
      setActionMsg(`Generated ${created.filename} (${created.recordCount} record(s)).`);
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : 'Failed to generate report.');
    }
  };

  const handleDownload = async (reportId: string) => {
    if (!orgId) return;
    setActionErr(null);
    setDownloadingId(reportId);
    try {
      const { blob, filename } = await downloadSecurityReport(orgId, reportId, accessToken);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : 'Failed to download report.');
    } finally {
      setDownloadingId(null);
    }
  };

  if (!activeOrg) {
    return (
      <EmptyState
        title="No organization selected"
        description="Select an organization to generate and export security reports."
      />
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
          Security Reporting &amp; Export
        </h1>
        <p className="text-sm text-zinc-400">
          Generate organization-wide and project-level posture, vulnerability, and scan execution
          reports from persisted VibeShield records.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Generate Security Report</CardTitle>
          <CardDescription>
            Exports are bounded (up to 1,000 findings / 365-day window), secret-redacted, and
            protected against CSV formula injection.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {actionErr ? (
            <div className="mb-4 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
              {actionErr}
            </div>
          ) : null}
          {actionMsg ? (
            <div className="mb-4 rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
              {actionMsg}
            </div>
          ) : null}

          <form onSubmit={handleGenerate} className="space-y-4">
            <div className="grid gap-4 md:grid-cols-3">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Report Type
                </label>
                <Select
                  aria-label="Report Type"
                  value={reportType}
                  onChange={(e) => setReportType(e.target.value as ReportType)}
                >
                  {reportTypes.length > 0 ? (
                    reportTypes.map((t) => (
                      <option key={t.type} value={t.type}>
                        {t.label}
                      </option>
                    ))
                  ) : (
                    <>
                      <option value="ORGANIZATION_POSTURE">Organization Security Posture</option>
                      <option value="PROJECT_SECURITY">Project Security Report</option>
                      <option value="VULNERABILITY_EXPORT">Vulnerability Report</option>
                      <option value="SCAN_EXECUTION">Scan Execution Report</option>
                    </>
                  )}
                </Select>
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Export Format
                </label>
                <Select
                  aria-label="Export Format"
                  value={format}
                  onChange={(e) => setFormat(e.target.value as ReportFormat)}
                >
                  <option value="PDF">PDF Document</option>
                  <option value="CSV">CSV (Spreadsheet-safe)</option>
                  <option value="JSON">JSON (Versioned Schema)</option>
                </Select>
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Project Scope {reportType === 'PROJECT_SECURITY' ? '(Required)' : '(Optional)'}
                </label>
                <Select
                  aria-label="Project Scope"
                  value={projectId}
                  required={reportType === 'PROJECT_SECURITY'}
                  onChange={(e) => setProjectId(e.target.value)}
                >
                  <option value="">All projects in organization</option>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </Select>
              </div>
            </div>

            <div className="grid gap-4 md:grid-cols-5">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  From Date
                </label>
                <Input
                  type="date"
                  aria-label="From Date"
                  value={fromDate}
                  onChange={(e) => setFromDate(e.target.value)}
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  To Date
                </label>
                <Input
                  type="date"
                  aria-label="To Date"
                  value={toDate}
                  onChange={(e) => setToDate(e.target.value)}
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Severity Filter
                </label>
                <Select
                  aria-label="Severity Filter"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as Severity | '')}
                >
                  <option value="">All severities</option>
                  <option value={Severity.CRITICAL}>Critical</option>
                  <option value={Severity.HIGH}>High</option>
                  <option value={Severity.MEDIUM}>Medium</option>
                  <option value={Severity.LOW}>Low</option>
                  <option value={Severity.INFO}>Info</option>
                </Select>
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Scanner Filter
                </label>
                <Select
                  aria-label="Scanner Filter"
                  value={scanner}
                  onChange={(e) => setScanner(e.target.value as PolicyScannerName | '')}
                >
                  <option value="">All scanners</option>
                  <option value="semgrep">Semgrep</option>
                  <option value="gitleaks">Gitleaks</option>
                  <option value="trivy">Trivy</option>
                  <option value="osv">OSV-Scanner</option>
                </Select>
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Branch Filter
                </label>
                <Input
                  placeholder="e.g. main"
                  aria-label="Branch Filter"
                  value={branch}
                  onChange={(e) => setBranch(e.target.value)}
                />
              </div>
            </div>

            {reportType === 'SCAN_EXECUTION' ? (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Scan ID (Required for Scan Execution Report)
                </label>
                <Input
                  required
                  placeholder="24-character Scan ObjectId"
                  aria-label="Scan ID"
                  value={scanId}
                  onChange={(e) => setScanId(e.target.value)}
                />
              </div>
            ) : null}

            <div className="flex justify-end">
              <Button type="submit" disabled={generateMutation.isPending}>
                {generateMutation.isPending ? 'Generating Report...' : 'Generate Report'}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Generated Report History</CardTitle>
          <CardDescription>
            Authorized downloads require active organization membership and never expose public
            URLs.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {historyQuery.isLoading ? (
            <LoadingState label="Loading report history..." />
          ) : historyQuery.isError ? (
            <ErrorState
              message={historyQuery.error.message}
              onRetry={() => void historyQuery.refetch()}
            />
          ) : history.length === 0 ? (
            <EmptyState
              title="No reports generated yet"
              description="Generate a PDF, CSV, or JSON report above to see it listed here."
            />
          ) : (
            <div className="space-y-2">
              {history.map((rep) => (
                <div
                  key={rep.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border p-3 text-xs"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <Badge variant="neutral">{rep.reportType}</Badge>
                      <Badge variant="info">{rep.format}</Badge>
                      {rep.truncated ? <Badge variant="warning">Truncated</Badge> : null}
                      <span className="font-mono text-zinc-200">{rep.filename}</span>
                    </div>
                    <p className="text-muted-foreground">
                      Records: {rep.recordCount} · Size: {(rep.sizeBytes / 1024).toFixed(1)} KB ·
                      Generated: {formatDateTime(rep.generatedAt)}
                    </p>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={downloadingId === rep.id}
                    onClick={() => void handleDownload(rep.id)}
                  >
                    {formatIcon(rep.format)}
                    <Download className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
                    {downloadingId === rep.id ? 'Downloading...' : `Download ${rep.format}`}
                  </Button>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
