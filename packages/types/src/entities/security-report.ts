import type { FindingCategory, FindingStatus } from '../enums/finding.js';
import type { ScanLifecycleStatus, ScanTriggerSource } from '../enums/scan-status.js';
import type { Severity } from '../enums/severity.js';
import type { PolicyEvaluationStatus, PolicyScannerName } from './security-policy.js';

export const REPORT_TYPES = [
  'ORGANIZATION_POSTURE',
  'PROJECT_SECURITY',
  'VULNERABILITY_EXPORT',
  'SCAN_EXECUTION',
] as const;

export type ReportType = (typeof REPORT_TYPES)[number];

export const REPORT_FORMATS = ['PDF', 'CSV', 'JSON'] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

export const REPORT_SCHEMA_VERSION = '1.0.0' as const;

export interface ReportFilterSummary {
  fromDate: string;
  toDate: string;
  projectId: string | null;
  scanId: string | null;
  branch: string | null;
  severity: Severity | null;
  scanner: PolicyScannerName | null;
}

export interface ReportDataFreshness {
  generatedAt: string;
  windowStart: string;
  windowEnd: string;
  recordCount: number;
  truncated: boolean;
  maxRecordsLimit: number;
  coverageNote: string;
}

export interface ReportTrendPoint {
  date: string;
  totalOccurrences: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  newFindingsCount: number;
  resolvedFindingsCount: number;
  scansTotal: number;
  scansCompleted: number;
  scansFailed: number;
}

export interface ReportTypeDescriptor {
  type: ReportType;
  label: string;
  description: string;
  supportedFormats: ReportFormat[];
  requiresProject: boolean;
  requiresScan: boolean;
}

export interface GeneratedReportView {
  id: string;
  organizationId: string;
  projectId: string | null;
  scanId: string | null;
  reportType: ReportType;
  format: ReportFormat;
  schemaVersion: string;
  requestedByUserId: string;
  filters: ReportFilterSummary;
  filename: string;
  contentType: string;
  sizeBytes: number;
  recordCount: number;
  truncated: boolean;
  generatedAt: string;
}

export interface VulnerabilityExportRow {
  findingId: string;
  projectId: string;
  branchKey: string;
  severity: Severity;
  status: FindingStatus;
  category: FindingCategory;
  scannerName: string;
  ruleId: string;
  title: string;
  filePath: string | null;
  startLine: number | null;
  evidenceSummary: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  resolvedAt: string | null;
  occurrenceCount: number;
}

export interface ScanExecutionReportRow {
  scanId: string;
  projectId: string;
  requestedRef: string;
  resolvedCommitSha: string | null;
  triggerSource: ScanTriggerSource;
  status: ScanLifecycleStatus;
  failureCode: string | null;
  queuedAt: string;
  startedAt: string | null;
  completedAt: string | null;
  failedAt: string | null;
  policyVersion: number | null;
  policyEvaluationStatus: PolicyEvaluationStatus | null;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  stages: Array<{
    scannerName: string;
    status: string;
    findingCount: number;
    failureCode: string | null;
  }>;
}
