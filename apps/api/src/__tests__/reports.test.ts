import express from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { REPORT_SCHEMA_VERSION, Severity } from '@vibeshield/types';
import {
  buildCsvReport,
  buildJsonReport,
  buildPdfReport,
  buildSafeReportFilename,
  escapeCsvCell,
  getContentTypeForFormat,
} from '../modules/reports/report-formatter.js';
import { createReportRouter } from '../modules/reports/report.routes.js';
import { generateReportSchema } from '../modules/reports/report.schemas.js';
import type { ReportService } from '../modules/reports/report.service.js';
import { ReportError } from '../modules/reports/report.types.js';
import { errorHandler } from '../middlewares/error-handler.js';

describe('Security Reporting & Export — Unit, Formatter & Route Tests', () => {
  it('protects CSV exports against spreadsheet formula injection and redacts secrets', () => {
    expect(escapeCsvCell('=CMD("calc")')).toBe('"\'=CMD(""calc"")"');
    expect(escapeCsvCell('+1+1')).toBe("'+1+1");
    expect(escapeCsvCell('-2+3')).toBe("'-2+3");
    expect(escapeCsvCell('@SUM(A1:A2)')).toBe("'@SUM(A1:A2)");
    expect(escapeCsvCell('  =HYPERLINK("http://evil")')).toBe('"\'  =HYPERLINK(""http://evil"")"');

    const csvBuf = buildCsvReport(
      ['Title', 'Evidence'],
      [['=1+1, test', 'token=ghp_1234567890abcdef1234567890abcdef1234']]
    );
    const csvText = csvBuf.toString('utf8');
    expect(csvText).not.toContain('ghp_1234567890abcdef1234567890abcdef1234');
    expect(csvText).toContain('[REDACTED_GITHUB_TOKEN]');
    expect(csvText).toContain('"\'=1+1, test"');
  });

  it('generates valid multi-page PDF 1.4 documents with secret redaction', () => {
    const pdf = buildPdfReport({
      title: 'Org Posture (Test)',
      subtitle: 'Risk: HIGH | token ghp_1234567890abcdef1234567890abcdef1234',
      generatedAt: '2026-12-12T10:00:00.000Z',
      scopeSummary: 'Organization org-1',
      severityBars: [
        { label: 'CRITICAL', count: 2 },
        { label: 'HIGH', count: 5 },
      ],
      sections: [
        {
          heading: 'Findings',
          lines: Array.from({ length: 55 }, (_, i) => `Finding #${i + 1}: SQL injection check`),
        },
      ],
      limitationsNote: 'Bounded to 1000 findings.',
    });

    const text = pdf.toString('utf8');
    expect(text.startsWith('%PDF-1.4\n')).toBe(true);
    expect(text).toContain('xref\n');
    expect(text).toContain('%%EOF\n');
    expect(text).not.toContain('ghp_1234567890abcdef1234567890abcdef1234');
    expect(text).toContain('[REDACTED');
  });

  it('produces versioned JSON exports and safe filenames/content-types', () => {
    const jsonBuf = buildJsonReport({ reportType: 'ORGANIZATION_POSTURE', count: 3 });
    const parsed = JSON.parse(jsonBuf.toString('utf8')) as { schemaVersion: string };
    expect(parsed.schemaVersion).toBe(REPORT_SCHEMA_VERSION);

    const now = new Date('2026-12-12T10:00:00.000Z');
    expect(buildSafeReportFilename('VULNERABILITY_EXPORT', 'CSV', now)).toBe(
      'vibeshield-vulnerability-export-2026-12-12.csv'
    );
    expect(getContentTypeForFormat('PDF')).toBe('application/pdf');
    expect(getContentTypeForFormat('CSV')).toBe('text/csv; charset=utf-8');
    expect(getContentTypeForFormat('JSON')).toBe('application/json; charset=utf-8');
  });

  it('validates report date ranges and required scope identifiers', () => {
    expect(
      generateReportSchema.safeParse({
        reportType: 'PROJECT_SECURITY',
        format: 'PDF',
      }).success
    ).toBe(false);

    expect(
      generateReportSchema.safeParse({
        reportType: 'SCAN_EXECUTION',
        format: 'PDF',
      }).success
    ).toBe(false);

    expect(
      generateReportSchema.safeParse({
        reportType: 'ORGANIZATION_POSTURE',
        format: 'JSON',
        fromDate: '2026-01-01T00:00:00.000Z',
        toDate: '2027-06-01T00:00:00.000Z',
      }).success
    ).toBe(false);

    expect(
      generateReportSchema.safeParse({
        reportType: 'VULNERABILITY_EXPORT',
        format: 'CSV',
        severity: Severity.HIGH,
        fromDate: '2026-11-01T00:00:00.000Z',
        toDate: '2026-12-01T00:00:00.000Z',
      }).success
    ).toBe(true);
  });

  it('enforces download security headers and tenant-scoped authorization', async () => {
    const orgId = '507f1f77bcf86cd799439011';
    const mockService: ReportService = {
      listReportTypes: () => [],
      generateReport: vi.fn(),
      listReportHistory: vi.fn(async () => ({
        reports: [],
        pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
      })),
      downloadReport: vi.fn(async (_actor, reqOrgId, reportId) => {
        if (reqOrgId !== orgId || reportId === 'missing') {
          throw new ReportError(404, 'REPORT_NOT_FOUND', 'Report not found');
        }
        return {
          filename: 'vibeshield-organization-posture-2026-12-12.pdf',
          contentType: 'application/pdf',
          buffer: Buffer.from('%PDF-1.4\n%%EOF\n'),
        };
      }),
    };

    const app = express();
    app.use((req, _res, next) => {
      req.auth = {
        user: {
          id: '507f1f77bcf86cd799439099',
          email: 'viewer@test.com',
          displayName: 'Viewer',
          createdAt: new Date(),
        },
        sessionId: 'sess-1',
      };
      next();
    });
    const requireOrgMembership: express.RequestHandler = (req, _res, next) => {
      req.organizationAuth = {
        organization: { id: orgId, name: 'Org', slug: 'org' },
        membership: { id: 'm1', role: 'VIEWER', status: 'ACTIVE' },
      };
      next();
    };
    app.use(
      '/organizations/:organizationId/reports',
      createReportRouter({ requireOrgMembership, reportService: mockService })
    );
    app.use(errorHandler);

    const dlRes = await request(app).get(`/organizations/${orgId}/reports/rep-1/download`);
    expect(dlRes.status).toBe(200);
    expect(dlRes.headers['content-disposition']).toBe(
      'attachment; filename="vibeshield-organization-posture-2026-12-12.pdf"'
    );
    expect(dlRes.headers['x-content-type-options']).toBe('nosniff');
    expect(dlRes.headers['cache-control']).toBe('private, no-store');

    const missingRes = await request(app).get(`/organizations/${orgId}/reports/missing/download`);
    expect(missingRes.status).toBe(404);
  });
});
