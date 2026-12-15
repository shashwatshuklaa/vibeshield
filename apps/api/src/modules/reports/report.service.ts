import {
  isValidObjectId,
  MAX_REPORT_ARTIFACT_BYTES,
  OrganizationModel,
  OrganizationSecurityPolicyModel,
  PolicyAuditLogModel,
  ProjectModel,
  ProjectRepositoryConnectionModel,
  RemediationPullRequestModel,
  RemediationSuggestionModel,
  ScanFindingOccurrenceModel,
  ScanModel,
  SecurityReportModel,
  toGeneratedReportView,
  toOrganizationSecurityPolicyView,
  toObjectId,
  VulnerabilityFindingModel,
} from '@vibeshield/database';
import {
  REPORT_SCHEMA_VERSION,
  Severity,
  type GeneratedReportView,
  type ReportDataFreshness,
  type ReportTrendPoint,
  type ReportTypeDescriptor,
  type ScanExecutionReportRow,
  type VulnerabilityExportRow,
} from '@vibeshield/types';
import { createOrganizationPostureService } from '../organizations/organization-posture.service.js';
import { OrganizationError } from '../organizations/organization.types.js';
import {
  buildCsvReport,
  buildJsonReport,
  buildPdfReport,
  buildSafeReportFilename,
  getContentTypeForFormat,
  sanitizeExportText,
} from './report-formatter.js';
import type { GenerateReportInput, ListReportHistoryQuery } from './report.schemas.js';
import { ReportError } from './report.types.js';

export const MAX_REPORT_ROWS = 1000;
export const MAX_REPORT_SCANS = 100;
export const DEFAULT_REPORT_WINDOW_DAYS = 30;

export const REPORT_TYPE_DESCRIPTORS: readonly ReportTypeDescriptor[] = [
  {
    type: 'ORGANIZATION_POSTURE',
    label: 'Organization Security Posture',
    description:
      'Executive summary of active projects, connected repositories, open findings by severity/category, policy compliance, and historical scan/finding trends.',
    supportedFormats: ['PDF', 'JSON', 'CSV'],
    requiresProject: false,
    requiresScan: false,
  },
  {
    type: 'PROJECT_SECURITY',
    label: 'Project Security Report',
    description:
      'Project repository posture, scan history, open findings, remediation progress, and policy evaluation results.',
    supportedFormats: ['PDF', 'JSON', 'CSV'],
    requiresProject: true,
    requiresScan: false,
  },
  {
    type: 'VULNERABILITY_EXPORT',
    label: 'Vulnerability Report',
    description:
      'Bounded tabular export of findings with severity, scanner, branch, sanitized evidence summary, timestamps, and occurrence counts.',
    supportedFormats: ['CSV', 'JSON', 'PDF'],
    requiresProject: false,
    requiresScan: false,
  },
  {
    type: 'SCAN_EXECUTION',
    label: 'Scan Execution Report',
    description:
      'Detailed execution report for a specific scan including lifecycle, scanner stages, failures, discovered findings, and policy snapshot.',
    supportedFormats: ['PDF', 'JSON', 'CSV'],
    requiresProject: false,
    requiresScan: true,
  },
];

export interface PaginatedReportHistoryResult {
  reports: GeneratedReportView[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface DownloadedReportResult {
  filename: string;
  contentType: string;
  buffer: Buffer;
}

export interface ReportService {
  listReportTypes(): ReportTypeDescriptor[];
  generateReport(
    actorUserId: string,
    organizationId: string,
    input: GenerateReportInput
  ): Promise<GeneratedReportView>;
  listReportHistory(
    organizationId: string,
    query: ListReportHistoryQuery
  ): Promise<PaginatedReportHistoryResult>;
  downloadReport(
    actorUserId: string,
    organizationId: string,
    reportId: string
  ): Promise<DownloadedReportResult>;
}

function assertValidOrgAndActor(organizationId: string, actorUserId?: string): void {
  if (!isValidObjectId(organizationId)) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }
  if (actorUserId !== undefined && !isValidObjectId(actorUserId)) {
    throw new ReportError(401, 'UNAUTHORIZED', 'Invalid actor identifier');
  }
}

async function computeHistoricalTrends(input: {
  organizationId: string;
  projectId?: string;
  fromDate: Date;
  toDate: Date;
  severity?: Severity;
  scanner?: string;
}): Promise<{ points: ReportTrendPoint[]; coverageNote: string }> {
  const orgObjId = toObjectId(input.organizationId);
  const projectObjId = input.projectId ? toObjectId(input.projectId) : null;

  const occMatch: Record<string, unknown> = {
    organizationId: orgObjId,
    detectedAt: { $gte: input.fromDate, $lte: input.toDate },
  };
  if (projectObjId) occMatch.projectId = projectObjId;
  if (input.severity) occMatch.severity = input.severity;
  if (input.scanner) occMatch['scanner.scannerName'] = input.scanner;

  const scanMatch: Record<string, unknown> = {
    organizationId: orgObjId,
    queuedAt: { $gte: input.fromDate, $lte: input.toDate },
  };
  if (projectObjId) scanMatch.projectId = projectObjId;

  const findingWindowMatch: Record<string, unknown> = {
    organizationId: orgObjId,
  };
  if (projectObjId) findingWindowMatch.projectId = projectObjId;
  if (input.severity) findingWindowMatch.severity = input.severity;
  if (input.scanner) findingWindowMatch['scanner.scannerName'] = input.scanner;

  const [occBuckets, scanBuckets, newBuckets, resolvedBuckets] = await Promise.all([
    ScanFindingOccurrenceModel.aggregate<{
      _id: string;
      total: number;
      critical: number;
      high: number;
      medium: number;
      low: number;
      info: number;
    }>([
      { $match: occMatch },
      {
        $group: {
          _id: { $dateToString: { format: '%Y-%m-%d', date: '$detectedAt' } },
          total: { $sum: 1 },
          critical: { $sum: { $cond: [{ $eq: ['$severity', Severity.CRITICAL] }, 1, 0] } },
          high: { $sum: { $cond: [{ $eq: ['$severity', Severity.HIGH] }, 1, 0] } },
          medium: { $sum: { $cond: [{ $eq: ['$severity', Severity.MEDIUM] }, 1, 0] } },
          low: { $sum: { $cond: [{ $eq: ['$severity', Severity.LOW] }, 1, 0] } },
          info: { $sum: { $cond: [{ $eq: ['$severity', Severity.INFO] }, 1, 0] } },
        },
      },
      { $sort: { _id: 1 } },
      { $limit: 366 },
    ]),
    ScanModel.aggregate<{
      _id: string;
      total: number;
      completed: number;
      failed: number;
    }>([
      { $match: scanMatch },
      {
        $group: {
          _id: { $dateToString: { format: '%Y-%m-%d', date: '$queuedAt' } },
          total: { $sum: 1 },
          completed: { $sum: { $cond: [{ $eq: ['$status', 'COMPLETED'] }, 1, 0] } },
          failed: { $sum: { $cond: [{ $eq: ['$status', 'FAILED'] }, 1, 0] } },
        },
      },
      { $sort: { _id: 1 } },
      { $limit: 366 },
    ]),
    VulnerabilityFindingModel.aggregate<{ _id: string; count: number }>([
      {
        $match: {
          ...findingWindowMatch,
          firstSeenAt: { $gte: input.fromDate, $lte: input.toDate },
        },
      },
      {
        $group: {
          _id: { $dateToString: { format: '%Y-%m-%d', date: '$firstSeenAt' } },
          count: { $sum: 1 },
        },
      },
      { $sort: { _id: 1 } },
      { $limit: 366 },
    ]),
    VulnerabilityFindingModel.aggregate<{ _id: string; count: number }>([
      {
        $match: {
          ...findingWindowMatch,
          resolvedAt: { $gte: input.fromDate, $lte: input.toDate },
        },
      },
      {
        $group: {
          _id: { $dateToString: { format: '%Y-%m-%d', date: '$resolvedAt' } },
          count: { $sum: 1 },
        },
      },
      { $sort: { _id: 1 } },
      { $limit: 366 },
    ]),
  ]);

  const byDate = new Map<string, ReportTrendPoint>();
  const ensureDate = (date: string): ReportTrendPoint => {
    let entry = byDate.get(date);
    if (!entry) {
      entry = {
        date,
        totalOccurrences: 0,
        criticalCount: 0,
        highCount: 0,
        mediumCount: 0,
        lowCount: 0,
        infoCount: 0,
        newFindingsCount: 0,
        resolvedFindingsCount: 0,
        scansTotal: 0,
        scansCompleted: 0,
        scansFailed: 0,
      };
      byDate.set(date, entry);
    }
    return entry;
  };

  for (const row of occBuckets) {
    const pt = ensureDate(row._id);
    pt.totalOccurrences = row.total;
    pt.criticalCount = row.critical;
    pt.highCount = row.high;
    pt.mediumCount = row.medium;
    pt.lowCount = row.low;
    pt.infoCount = row.info;
  }
  for (const row of scanBuckets) {
    const pt = ensureDate(row._id);
    pt.scansTotal = row.total;
    pt.scansCompleted = row.completed;
    pt.scansFailed = row.failed;
  }
  for (const row of newBuckets) {
    ensureDate(row._id).newFindingsCount = row.count;
  }
  for (const row of resolvedBuckets) {
    ensureDate(row._id).resolvedFindingsCount = row.count;
  }

  const points = [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date));
  const coverageNote =
    points.length === 0
      ? 'No persisted scan or finding occurrence records exist in the selected date window. No historical values were interpolated.'
      : `Historical series derived strictly from ${points.length} active day(s) of persisted Scan, ScanFindingOccurrence, and VulnerabilityFinding records. Days without scan activity are omitted rather than fabricated.`;

  return { points, coverageNote };
}

export function createReportService(deps: { now?: () => Date } = {}): ReportService {
  const getNow = deps.now ?? (() => new Date());
  const postureService = createOrganizationPostureService();

  return {
    listReportTypes(): ReportTypeDescriptor[] {
      return [...REPORT_TYPE_DESCRIPTORS];
    },

    async generateReport(
      actorUserId: string,
      organizationId: string,
      input: GenerateReportInput
    ): Promise<GeneratedReportView> {
      assertValidOrgAndActor(organizationId, actorUserId);

      const now = getNow();
      const toDate = input.toDate ?? now;
      const fromDate =
        input.fromDate ?? new Date(toDate.getTime() - DEFAULT_REPORT_WINDOW_DAYS * 86_400_000);

      const org = await OrganizationModel.findById(organizationId).select('_id name').lean();
      if (!org) {
        throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
      }

      let checkedProject: { _id: unknown; name: string } | null = null;
      if (input.projectId) {
        if (!isValidObjectId(input.projectId)) {
          throw new ReportError(400, 'VALIDATION_ERROR', 'Invalid project identifier');
        }
        checkedProject = await ProjectModel.findOne({
          _id: input.projectId,
          organizationId,
        })
          .select('_id name')
          .lean();
        if (!checkedProject) {
          throw new ReportError(404, 'PROJECT_NOT_FOUND', 'Project not found');
        }
      }

      if (input.scanId && !isValidObjectId(input.scanId)) {
        throw new ReportError(400, 'VALIDATION_ERROR', 'Invalid scan identifier');
      }

      let buffer: Buffer;
      let recordCount = 0;
      let truncated = false;
      let resolvedProjectId: string | null = input.projectId ?? null;
      let resolvedScanId: string | null = input.scanId ?? null;

      if (input.reportType === 'ORGANIZATION_POSTURE') {
        const [posture, policyDoc, trends, recentScans] = await Promise.all([
          postureService.getOrganizationSecurityPosture(organizationId),
          OrganizationSecurityPolicyModel.findOne({ organizationId }).lean(),
          computeHistoricalTrends({
            organizationId,
            fromDate,
            toDate,
            severity: input.severity,
            scanner: input.scanner,
          }),
          ScanModel.find({
            organizationId,
            queuedAt: { $gte: fromDate, $lte: toDate },
          })
            .select('_id policySnapshot.evaluationStatus queuedAt')
            .sort({ queuedAt: -1 })
            .limit(MAX_REPORT_SCANS)
            .lean(),
        ]);

        const policyView = toOrganizationSecurityPolicyView(organizationId, policyDoc);
        const policyViolatedScans = recentScans.filter(
          (s) => s.policySnapshot?.evaluationStatus === 'VIOLATED'
        ).length;
        const policyWarningScans = recentScans.filter(
          (s) => s.policySnapshot?.evaluationStatus === 'WARNING'
        ).length;

        recordCount = posture.projects.length;
        truncated = posture.limits.projectsTruncated;

        const freshness: ReportDataFreshness = {
          generatedAt: now.toISOString(),
          windowStart: fromDate.toISOString(),
          windowEnd: toDate.toISOString(),
          recordCount,
          truncated,
          maxRecordsLimit: posture.limits.maxProjectsEvaluated,
          coverageNote: trends.coverageNote,
        };

        if (input.format === 'JSON') {
          buffer = buildJsonReport({
            reportType: input.reportType,
            generatedAt: now.toISOString(),
            organization: { id: organizationId, name: sanitizeExportText(org.name, 120) },
            dataFreshness: freshness,
            policySummary: {
              version: policyView.version,
              enforcementMode: policyView.enforcementMode,
              blockingSeverity: policyView.severity.blockingSeverity,
              violatedScansInWindow: policyViolatedScans,
              warningScansInWindow: policyWarningScans,
            },
            posture,
            trends: trends.points,
          });
        } else if (input.format === 'CSV') {
          const headers = [
            'Project ID',
            'Project Name',
            'Repository',
            'Latest Scan Status',
            'Outdated Scan',
            'Open Total',
            'Critical',
            'High',
            'Medium',
            'Low',
            'Info',
          ];
          const rows = posture.projects.map((p) => [
            p.projectId,
            p.name,
            p.repositoryFullName ?? 'Not connected',
            p.latestScan?.status ?? 'NEVER_SCANNED',
            p.isScanOutdated ? 'YES' : 'NO',
            p.openFindings.total,
            p.openFindings.critical,
            p.openFindings.high,
            p.openFindings.medium,
            p.openFindings.low,
            p.openFindings.info,
          ]);
          buffer = buildCsvReport(headers, rows);
        } else {
          buffer = buildPdfReport({
            title: `Organization Security Posture — ${sanitizeExportText(org.name, 100)}`,
            subtitle: `Risk Level: ${posture.summary.riskLevel} | Policy v${policyView.version} (${policyView.enforcementMode})`,
            generatedAt: now.toISOString(),
            scopeSummary: `Organization ${organizationId} | Window ${fromDate.toISOString().slice(0, 10)} to ${toDate.toISOString().slice(0, 10)}`,
            severityBars: [
              { label: 'CRITICAL', count: posture.openFindingsBySeverity.CRITICAL },
              { label: 'HIGH', count: posture.openFindingsBySeverity.HIGH },
              { label: 'MEDIUM', count: posture.openFindingsBySeverity.MEDIUM },
              { label: 'LOW', count: posture.openFindingsBySeverity.LOW },
              { label: 'INFO', count: posture.openFindingsBySeverity.INFO },
            ],
            sections: [
              {
                heading: 'Executive Summary',
                lines: [
                  `Active Projects: ${posture.summary.totalActiveProjects} (Connected Repos: ${posture.summary.connectedRepositoriesCount})`,
                  `Open Findings: ${posture.summary.totalOpenFindings} (Critical+High: ${posture.summary.criticalAndHighOpen})`,
                  `Scan Health: Failed=${posture.scanHealth.projectsWithFailedLatestScan}, Outdated=${posture.scanHealth.projectsWithOutdatedScan}, Never Scanned=${posture.scanHealth.projectsWithNoScans}`,
                  `Policy Compliance in Window: Violated=${policyViolatedScans}, Warning=${policyWarningScans}`,
                ],
              },
              {
                heading: 'Project Posture Breakdown',
                lines: posture.projects
                  .slice(0, 30)
                  .map(
                    (p) =>
                      `${p.name} (${p.repositoryFullName ?? 'No repo'}): Open=${p.openFindings.total} [C:${p.openFindings.critical} H:${p.openFindings.high} M:${p.openFindings.medium}] | Latest=${p.latestScan?.status ?? 'NONE'}`
                  ),
              },
              {
                heading: 'Historical Trends (Persisted Records)',
                lines:
                  trends.points.length > 0
                    ? trends.points
                        .slice(-14)
                        .map(
                          (pt) =>
                            `${pt.date}: Occurrences=${pt.totalOccurrences} (C:${pt.criticalCount} H:${pt.highCount}), New=${pt.newFindingsCount}, Resolved=${pt.resolvedFindingsCount}, Scans=${pt.scansTotal} (Done:${pt.scansCompleted} Failed:${pt.scansFailed})`
                        )
                    : ['No persisted scan or occurrence activity in this date window.'],
              },
            ],
            limitationsNote: freshness.coverageNote,
          });
        }
      } else if (input.reportType === 'PROJECT_SECURITY') {
        const projectId = input.projectId!;
        const project = checkedProject;
        const [connection, scans, findings, suggestions, prs, trends] = await Promise.all([
          ProjectRepositoryConnectionModel.findOne({
            organizationId,
            projectId,
            isActive: true,
          })
            .select('fullName defaultBranch')
            .lean(),
          ScanModel.find({
            organizationId,
            projectId,
            queuedAt: { $gte: fromDate, $lte: toDate },
            ...(input.branch ? { requestedRef: input.branch } : {}),
          })
            .select(
              '_id status requestedRef resolvedCommitSha failureCode policySnapshot.evaluationStatus queuedAt'
            )
            .sort({ queuedAt: -1 })
            .limit(MAX_REPORT_SCANS)
            .lean(),
          VulnerabilityFindingModel.find({
            organizationId,
            projectId,
            ...(input.branch ? { branchKey: input.branch } : {}),
            ...(input.severity ? { severity: input.severity } : {}),
            ...(input.scanner ? { 'scanner.scannerName': input.scanner } : {}),
          })
            .select(
              '_id severity status category scanner.scannerName ruleId title branchKey firstSeenAt lastSeenAt'
            )
            .sort({ severity: 1, lastSeenAt: -1 })
            .limit(MAX_REPORT_ROWS)
            .lean(),
          RemediationSuggestionModel.countDocuments({ organizationId, projectId }),
          RemediationPullRequestModel.countDocuments({
            organizationId,
            projectId,
            status: 'PR_OPENED',
          }),
          computeHistoricalTrends({
            organizationId,
            projectId,
            fromDate,
            toDate,
            severity: input.severity,
            scanner: input.scanner,
          }),
        ]);

        if (!project) {
          throw new ReportError(404, 'PROJECT_NOT_FOUND', 'Project not found');
        }

        recordCount = findings.length;
        truncated = findings.length >= MAX_REPORT_ROWS;

        const openFindings = findings.filter((f) => f.status === 'OPEN');
        const counts = {
          CRITICAL: openFindings.filter((f) => f.severity === Severity.CRITICAL).length,
          HIGH: openFindings.filter((f) => f.severity === Severity.HIGH).length,
          MEDIUM: openFindings.filter((f) => f.severity === Severity.MEDIUM).length,
          LOW: openFindings.filter((f) => f.severity === Severity.LOW).length,
          INFO: openFindings.filter((f) => f.severity === Severity.INFO).length,
        };

        const freshness: ReportDataFreshness = {
          generatedAt: now.toISOString(),
          windowStart: fromDate.toISOString(),
          windowEnd: toDate.toISOString(),
          recordCount,
          truncated,
          maxRecordsLimit: MAX_REPORT_ROWS,
          coverageNote: trends.coverageNote,
        };

        if (input.format === 'JSON') {
          buffer = buildJsonReport({
            reportType: input.reportType,
            generatedAt: now.toISOString(),
            organizationId,
            project: {
              id: projectId,
              name: sanitizeExportText(project.name, 120),
              repository: connection?.fullName ?? null,
              defaultBranch: connection?.defaultBranch ?? null,
              latestCommitSha: scans[0]?.resolvedCommitSha ?? null,
            },
            dataFreshness: freshness,
            openFindingsBySeverity: counts,
            remediationSummary: { suggestionsCount: suggestions, openPullRequestsCount: prs },
            scans: scans.map((s) => ({
              id: s._id.toString(),
              status: s.status,
              requestedRef: s.requestedRef,
              resolvedCommitSha: s.resolvedCommitSha ?? null,
              failureCode: s.failureCode ?? null,
              policyEvaluationStatus: s.policySnapshot?.evaluationStatus ?? null,
              queuedAt: s.queuedAt.toISOString(),
            })),
            trends: trends.points,
          });
        } else if (input.format === 'CSV') {
          const headers = [
            'Finding ID',
            'Severity',
            'Status',
            'Category',
            'Scanner',
            'Rule ID',
            'Title',
            'Branch',
            'First Seen',
            'Last Seen',
          ];
          const rows = findings.map((f) => [
            f._id.toString(),
            f.severity,
            f.status,
            f.category,
            f.scanner.scannerName,
            f.ruleId,
            f.title,
            f.branchKey,
            f.firstSeenAt.toISOString(),
            f.lastSeenAt.toISOString(),
          ]);
          buffer = buildCsvReport(headers, rows);
        } else {
          buffer = buildPdfReport({
            title: `Project Security Report — ${sanitizeExportText(project.name, 100)}`,
            subtitle: `Repository: ${connection?.fullName ?? 'Not connected'} | Default Branch: ${connection?.defaultBranch ?? 'N/A'}`,
            generatedAt: now.toISOString(),
            scopeSummary: `Project ${projectId} | Latest Commit: ${scans[0]?.resolvedCommitSha?.slice(0, 12) ?? 'N/A'}`,
            severityBars: [
              { label: 'CRITICAL', count: counts.CRITICAL },
              { label: 'HIGH', count: counts.HIGH },
              { label: 'MEDIUM', count: counts.MEDIUM },
              { label: 'LOW', count: counts.LOW },
              { label: 'INFO', count: counts.INFO },
            ],
            sections: [
              {
                heading: 'Project Summary & Remediation',
                lines: [
                  `Open Findings: ${openFindings.length} (Total matching filter: ${findings.length})`,
                  `AI Remediation Suggestions: ${suggestions} | Remediation PRs Opened: ${prs}`,
                  `Scans in Window: ${scans.length} (Failed: ${scans.filter((s) => s.status === 'FAILED').length})`,
                ],
              },
              {
                heading: 'Recent Scan History',
                lines:
                  scans.length > 0
                    ? scans
                        .slice(0, 20)
                        .map(
                          (s) =>
                            `${s.queuedAt.toISOString().slice(0, 16)} | ${s.requestedRef} | ${s.status} | Policy=${s.policySnapshot?.evaluationStatus ?? 'N/A'} ${s.failureCode ? `(${s.failureCode})` : ''}`
                        )
                    : ['No scans recorded in the selected window.'],
              },
            ],
            limitationsNote: freshness.coverageNote,
          });
        }
      } else if (input.reportType === 'VULNERABILITY_EXPORT') {
        const findingFilter: Record<string, unknown> = {
          organizationId,
          lastSeenAt: { $gte: fromDate, $lte: toDate },
        };
        if (input.projectId) findingFilter.projectId = input.projectId;
        if (input.branch) findingFilter.branchKey = input.branch;
        if (input.severity) findingFilter.severity = input.severity;
        if (input.scanner) findingFilter['scanner.scannerName'] = input.scanner;

        const findings = await VulnerabilityFindingModel.find(findingFilter)
          .select(
            '_id projectId branchKey severity status category scanner.scannerName ruleId title location.filePath location.startLine evidence.redactedExcerpt firstSeenAt lastSeenAt resolvedAt'
          )
          .sort({ lastSeenAt: -1, _id: -1 })
          .limit(MAX_REPORT_ROWS + 1)
          .lean();

        truncated = findings.length > MAX_REPORT_ROWS;
        const boundedFindings = findings.slice(0, MAX_REPORT_ROWS);
        recordCount = boundedFindings.length;

        const findingIds = boundedFindings.map((f) => f._id);
        const occCounts =
          findingIds.length > 0
            ? await ScanFindingOccurrenceModel.aggregate<{ _id: unknown; count: number }>([
                {
                  $match: {
                    organizationId: toObjectId(organizationId),
                    findingId: { $in: findingIds },
                  },
                },
                { $group: { _id: '$findingId', count: { $sum: 1 } } },
              ])
            : [];
        const occMap = new Map<string, number>();
        for (const c of occCounts) {
          if (c._id) occMap.set(String(c._id), c.count);
        }

        const exportRows: VulnerabilityExportRow[] = boundedFindings.map((f) => ({
          findingId: f._id.toString(),
          projectId: f.projectId.toString(),
          branchKey: f.branchKey,
          severity: f.severity,
          status: f.status,
          category: f.category,
          scannerName: f.scanner.scannerName,
          ruleId: f.ruleId,
          title: sanitizeExportText(f.title, 200),
          filePath: f.location?.filePath ? sanitizeExportText(f.location.filePath, 200) : null,
          startLine: f.location?.startLine ?? null,
          evidenceSummary: f.evidence?.redactedExcerpt
            ? sanitizeExportText(f.evidence.redactedExcerpt, 200)
            : null,
          firstSeenAt: f.firstSeenAt.toISOString(),
          lastSeenAt: f.lastSeenAt.toISOString(),
          resolvedAt: f.resolvedAt ? f.resolvedAt.toISOString() : null,
          occurrenceCount: occMap.get(f._id.toString()) ?? 1,
        }));

        const freshness: ReportDataFreshness = {
          generatedAt: now.toISOString(),
          windowStart: fromDate.toISOString(),
          windowEnd: toDate.toISOString(),
          recordCount,
          truncated,
          maxRecordsLimit: MAX_REPORT_ROWS,
          coverageNote: truncated
            ? `Export capped at ${MAX_REPORT_ROWS} findings; refine date, project, or severity filters for complete coverage.`
            : 'Complete bounded export of persisted findings matching the selected filters.',
        };

        if (input.format === 'JSON') {
          buffer = buildJsonReport({
            reportType: input.reportType,
            generatedAt: now.toISOString(),
            organizationId,
            dataFreshness: freshness,
            findings: exportRows,
          });
        } else if (input.format === 'CSV') {
          const headers = [
            'Finding ID',
            'Project ID',
            'Branch',
            'Severity',
            'Status',
            'Category',
            'Scanner',
            'Rule ID',
            'Title',
            'File Path',
            'Line',
            'Sanitized Evidence',
            'First Detected',
            'Last Observed',
            'Resolved At',
            'Occurrences',
          ];
          const rows = exportRows.map((r) => [
            r.findingId,
            r.projectId,
            r.branchKey,
            r.severity,
            r.status,
            r.category,
            r.scannerName,
            r.ruleId,
            r.title,
            r.filePath ?? '',
            r.startLine ?? '',
            r.evidenceSummary ?? '',
            r.firstSeenAt,
            r.lastSeenAt,
            r.resolvedAt ?? '',
            r.occurrenceCount,
          ]);
          buffer = buildCsvReport(headers, rows);
        } else {
          buffer = buildPdfReport({
            title: `Vulnerability Export — ${sanitizeExportText(org.name, 100)}`,
            subtitle: `Total Findings Exported: ${exportRows.length}${truncated ? ' (Truncated)' : ''}`,
            generatedAt: now.toISOString(),
            scopeSummary: `Organization ${organizationId} | Window ${fromDate.toISOString().slice(0, 10)} to ${toDate.toISOString().slice(0, 10)}`,
            sections: [
              {
                heading: 'Findings Summary',
                lines:
                  exportRows.length > 0
                    ? exportRows
                        .slice(0, 60)
                        .map(
                          (r) =>
                            `[${r.severity}] (${r.status}) ${r.scannerName}/${r.ruleId}: ${r.title} (${r.filePath ?? 'N/A'}:${r.startLine ?? 0})`
                        )
                    : ['No findings match the selected filters.'],
              },
            ],
            limitationsNote: freshness.coverageNote,
          });
        }
      } else {
        // SCAN_EXECUTION
        const scanId = input.scanId!;
        const scan = await ScanModel.findOne({ _id: scanId, organizationId }).lean();
        if (!scan) {
          throw new ReportError(404, 'SCAN_NOT_FOUND', 'Scan not found');
        }
        resolvedProjectId = scan.projectId.toString();
        resolvedScanId = scan._id.toString();

        const occurrenceTotal = await ScanFindingOccurrenceModel.countDocuments({
          organizationId,
          scanId,
        });

        recordCount = Math.min(occurrenceTotal, MAX_REPORT_ROWS);
        truncated = occurrenceTotal >= MAX_REPORT_ROWS;

        const scanRow: ScanExecutionReportRow = {
          scanId: scan._id.toString(),
          projectId: scan.projectId.toString(),
          requestedRef: scan.requestedRef,
          resolvedCommitSha: scan.resolvedCommitSha ?? null,
          triggerSource: scan.triggerSource,
          status: scan.status,
          failureCode: scan.failureCode ?? null,
          queuedAt: scan.queuedAt.toISOString(),
          startedAt: scan.startedAt ? scan.startedAt.toISOString() : null,
          completedAt: scan.completedAt ? scan.completedAt.toISOString() : null,
          failedAt: scan.failedAt ? scan.failedAt.toISOString() : null,
          policyVersion: scan.policySnapshot?.organizationPolicyVersion ?? null,
          policyEvaluationStatus: scan.policySnapshot?.evaluationStatus ?? null,
          totalFindings: scan.findingSummary?.totalFindings ?? recordCount,
          criticalCount: scan.findingSummary?.criticalCount ?? 0,
          highCount: scan.findingSummary?.highCount ?? 0,
          stages: (scan.scannerStages ?? []).map((st) => ({
            scannerName: st.scannerName,
            status: st.status,
            findingCount: st.findingCount,
            failureCode: st.failureCode ?? null,
          })),
        };

        if (input.format === 'JSON') {
          buffer = buildJsonReport({
            reportType: input.reportType,
            generatedAt: now.toISOString(),
            organizationId,
            scan: scanRow,
            policySnapshot: scan.policySnapshot ?? null,
            occurrencesCount: recordCount,
          });
        } else if (input.format === 'CSV') {
          const headers = [
            'Scan ID',
            'Scanner',
            'Stage Status',
            'Finding Count',
            'Failure Code',
            'Scan Status',
            'Policy Status',
          ];
          const rows = scanRow.stages.map((st) => [
            scanRow.scanId,
            st.scannerName,
            st.status,
            st.findingCount,
            st.failureCode ?? '',
            scanRow.status,
            scanRow.policyEvaluationStatus ?? 'N/A',
          ]);
          buffer = buildCsvReport(headers, rows);
        } else {
          buffer = buildPdfReport({
            title: `Scan Execution Report — ${scanRow.scanId}`,
            subtitle: `Status: ${scanRow.status} | Ref: ${scanRow.requestedRef} | Source: ${scanRow.triggerSource}`,
            generatedAt: now.toISOString(),
            scopeSummary: `Scan ${scanRow.scanId} | Commit: ${scanRow.resolvedCommitSha ?? 'N/A'}`,
            sections: [
              {
                heading: 'Lifecycle & Policy Snapshot',
                lines: [
                  `Queued: ${scanRow.queuedAt} | Completed: ${scanRow.completedAt ?? 'N/A'} | Failed: ${scanRow.failedAt ?? 'N/A'}`,
                  `Failure Code: ${scanRow.failureCode ?? 'None'}`,
                  `Policy Version: ${scanRow.policyVersion ?? 'N/A'} | Evaluation: ${scanRow.policyEvaluationStatus ?? 'N/A'}`,
                  `Findings Discovered: ${scanRow.totalFindings} (Critical: ${scanRow.criticalCount}, High: ${scanRow.highCount})`,
                ],
              },
              {
                heading: 'Scanner Stages',
                lines:
                  scanRow.stages.length > 0
                    ? scanRow.stages.map(
                        (st) =>
                          `${st.scannerName}: ${st.status} | Findings: ${st.findingCount}${st.failureCode ? ` | Failure: ${st.failureCode}` : ''}`
                      )
                    : ['No scanner stage telemetry recorded for this scan.'],
              },
            ],
            limitationsNote:
              'Scan execution data reflects persisted ScanModel and ScanFindingOccurrenceModel records.',
          });
        }
      }

      if (buffer.byteLength > MAX_REPORT_ARTIFACT_BYTES) {
        throw new ReportError(
          413,
          'REPORT_TOO_LARGE',
          'Generated report exceeds maximum allowed size; narrow filters and retry.'
        );
      }

      const filename = buildSafeReportFilename(input.reportType, input.format, now);
      const contentType = getContentTypeForFormat(input.format);

      const created = await SecurityReportModel.create({
        organizationId,
        projectId: resolvedProjectId,
        scanId: resolvedScanId,
        reportType: input.reportType,
        format: input.format,
        schemaVersion: REPORT_SCHEMA_VERSION,
        requestedByUserId: actorUserId,
        filters: {
          fromDate,
          toDate,
          projectId: resolvedProjectId,
          scanId: resolvedScanId,
          branch: input.branch ?? null,
          severity: input.severity ?? null,
          scanner: input.scanner ?? null,
        },
        filename,
        contentType,
        sizeBytes: buffer.byteLength,
        recordCount,
        truncated,
        contentBase64: buffer.toString('base64'),
      });

      await PolicyAuditLogModel.create({
        organizationId,
        projectId: resolvedProjectId,
        actorUserId,
        action: 'REPORT_GENERATED',
        previousVersion: null,
        newVersion: null,
        metadata: {
          reportId: created._id.toString(),
          reportType: input.reportType,
          format: input.format,
          recordCount,
        },
        createdAt: now,
      }).catch(() => undefined);

      return toGeneratedReportView(created);
    },

    async listReportHistory(
      organizationId: string,
      query: ListReportHistoryQuery
    ): Promise<PaginatedReportHistoryResult> {
      assertValidOrgAndActor(organizationId);

      const filter: Record<string, unknown> = { organizationId };
      if (query.reportType) {
        filter.reportType = query.reportType;
      }

      const skip = (query.page - 1) * query.limit;
      const [docs, total] = await Promise.all([
        SecurityReportModel.find(filter)
          .select('-contentBase64')
          .sort({ createdAt: -1, _id: -1 })
          .skip(skip)
          .limit(query.limit)
          .lean(),
        SecurityReportModel.countDocuments(filter),
      ]);

      return {
        reports: docs.map(toGeneratedReportView),
        pagination: {
          page: query.page,
          limit: query.limit,
          total,
          totalPages: total === 0 ? 0 : Math.ceil(total / query.limit),
        },
      };
    },

    async downloadReport(
      actorUserId: string,
      organizationId: string,
      reportId: string
    ): Promise<DownloadedReportResult> {
      assertValidOrgAndActor(organizationId, actorUserId);
      if (!isValidObjectId(reportId)) {
        throw new ReportError(400, 'VALIDATION_ERROR', 'Invalid report identifier');
      }

      const doc = await SecurityReportModel.findOne({ _id: reportId, organizationId })
        .select('+contentBase64')
        .lean();

      if (!doc) {
        throw new ReportError(404, 'REPORT_NOT_FOUND', 'Report not found');
      }

      await PolicyAuditLogModel.create({
        organizationId,
        projectId: doc.projectId ?? null,
        actorUserId,
        action: 'REPORT_DOWNLOADED',
        previousVersion: null,
        newVersion: null,
        metadata: {
          reportId,
          reportType: doc.reportType,
          format: doc.format,
        },
        createdAt: getNow(),
      }).catch(() => undefined);

      return {
        filename: doc.filename,
        contentType: doc.contentType,
        buffer: Buffer.from(doc.contentBase64, 'base64'),
      };
    },
  };
}
