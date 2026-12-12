import { Schema, type HydratedDocument, type Model, type Types } from 'mongoose';
import {
  POLICY_SCANNER_NAMES,
  REPORT_FORMATS,
  REPORT_SCHEMA_VERSION,
  REPORT_TYPES,
  Severity,
  type GeneratedReportView,
  type PolicyScannerName,
  type ReportFormat,
  type ReportType,
} from '@vibeshield/types';
import { getOrCreateModel } from '../utils/normalization.js';

export const REPORT_RETENTION_DAYS = 30;
export const MAX_REPORT_ARTIFACT_BYTES = 4 * 1024 * 1024; // 4 MB safety cap

export interface SecurityReportAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId | null;
  scanId: Types.ObjectId | null;
  reportType: ReportType;
  format: ReportFormat;
  schemaVersion: string;
  requestedByUserId: Types.ObjectId;
  filters: {
    fromDate: Date;
    toDate: Date;
    projectId: string | null;
    scanId: string | null;
    branch: string | null;
    severity: Severity | null;
    scanner: PolicyScannerName | null;
  };
  filename: string;
  contentType: string;
  sizeBytes: number;
  recordCount: number;
  truncated: boolean;
  contentBase64: string;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

export type SecurityReportDocument = HydratedDocument<SecurityReportAttributes>;

export const securityReportSchema = new Schema<SecurityReportAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', default: null },
    scanId: { type: Schema.Types.ObjectId, ref: 'Scan', default: null },
    reportType: { type: String, enum: REPORT_TYPES, required: true },
    format: { type: String, enum: REPORT_FORMATS, required: true },
    schemaVersion: { type: String, required: true, default: REPORT_SCHEMA_VERSION },
    requestedByUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    filters: {
      type: new Schema(
        {
          fromDate: { type: Date, required: true },
          toDate: { type: Date, required: true },
          projectId: { type: String, default: null },
          scanId: { type: String, default: null },
          branch: { type: String, default: null },
          severity: { type: String, enum: [...Object.values(Severity), null], default: null },
          scanner: { type: String, enum: [...POLICY_SCANNER_NAMES, null], default: null },
        },
        { _id: false, strict: 'throw' }
      ),
      required: true,
    },
    filename: { type: String, required: true, maxlength: 180 },
    contentType: { type: String, required: true, maxlength: 100 },
    sizeBytes: { type: Number, required: true, min: 0, max: MAX_REPORT_ARTIFACT_BYTES },
    recordCount: { type: Number, required: true, min: 0 },
    truncated: { type: Boolean, required: true, default: false },
    contentBase64: { type: String, required: true, select: false },
    expiresAt: {
      type: Date,
      required: true,
      default: () => new Date(Date.now() + REPORT_RETENTION_DAYS * 24 * 60 * 60 * 1000),
    },
  },
  {
    collection: 'security_reports',
    timestamps: true,
  }
);

securityReportSchema.index(
  { organizationId: 1, createdAt: -1 },
  { name: 'security_reports_org_created_idx' }
);
securityReportSchema.index(
  { expiresAt: 1 },
  { expireAfterSeconds: 0, name: 'security_reports_ttl_idx' }
);

export const SecurityReportModel: Model<SecurityReportAttributes> =
  getOrCreateModel<SecurityReportAttributes>('SecurityReport', securityReportSchema);

export function toGeneratedReportView(
  doc: SecurityReportAttributes & { _id: { toString(): string } }
): GeneratedReportView {
  return {
    id: doc._id.toString(),
    organizationId: doc.organizationId.toString(),
    projectId: doc.projectId ? doc.projectId.toString() : null,
    scanId: doc.scanId ? doc.scanId.toString() : null,
    reportType: doc.reportType,
    format: doc.format,
    schemaVersion: doc.schemaVersion,
    requestedByUserId: doc.requestedByUserId.toString(),
    filters: {
      fromDate: doc.filters.fromDate.toISOString(),
      toDate: doc.filters.toDate.toISOString(),
      projectId: doc.filters.projectId ?? null,
      scanId: doc.filters.scanId ?? null,
      branch: doc.filters.branch ?? null,
      severity: doc.filters.severity ?? null,
      scanner: doc.filters.scanner ?? null,
    },
    filename: doc.filename,
    contentType: doc.contentType,
    sizeBytes: doc.sizeBytes,
    recordCount: doc.recordCount,
    truncated: Boolean(doc.truncated),
    generatedAt: doc.createdAt.toISOString(),
  };
}
