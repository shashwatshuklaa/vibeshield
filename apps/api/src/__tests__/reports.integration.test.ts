import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  connectDatabase,
  disconnectDatabase,
  OrganizationMembershipModel,
  OrganizationModel,
  PolicyAuditLogModel,
  ProjectModel,
  ScanFindingOccurrenceModel,
  ScanModel,
  SecurityReportModel,
  UserModel,
  VulnerabilityFindingModel,
} from '@vibeshield/database';
import { Severity } from '@vibeshield/types';
import { createReportService } from '../modules/reports/report.service.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

describe.skipIf(!REPLICA_URI)(
  'Security Reporting & Export — Real MongoDB Integration Tests',
  () => {
    beforeAll(async () => {
      await connectDatabase(REPLICA_URI!, { serverSelectionTimeoutMS: 10_000 });
      await Promise.all([
        UserModel.syncIndexes(),
        OrganizationModel.syncIndexes(),
        OrganizationMembershipModel.syncIndexes(),
        ProjectModel.syncIndexes(),
        ScanModel.syncIndexes(),
        VulnerabilityFindingModel.syncIndexes(),
        ScanFindingOccurrenceModel.syncIndexes(),
        SecurityReportModel.syncIndexes(),
        PolicyAuditLogModel.syncIndexes(),
      ]);
    });

    beforeEach(async () => {
      await Promise.all([
        UserModel.deleteMany({}),
        OrganizationModel.deleteMany({}),
        OrganizationMembershipModel.deleteMany({}),
        ProjectModel.deleteMany({}),
        ScanModel.deleteMany({}),
        VulnerabilityFindingModel.deleteMany({}),
        ScanFindingOccurrenceModel.deleteMany({}),
        SecurityReportModel.deleteMany({}),
        PolicyAuditLogModel.deleteMany({}),
      ]);
    });

    afterAll(async () => {
      await disconnectDatabase();
    });

    it('generates tenant-isolated reports with historical trends, redaction, and audit logs', async () => {
      const user = await UserModel.create({
        email: 'rep@vibeshield.dev',
        displayName: 'Reporter',
        passwordHash: 'hash',
      });
      const org1 = await OrganizationModel.create({
        name: 'Org One',
        slug: 'org-one',
        createdBy: user._id,
      });
      const org2 = await OrganizationModel.create({
        name: 'Org Two',
        slug: 'org-two',
        createdBy: user._id,
      });
      await OrganizationMembershipModel.create([
        { organizationId: org1._id, userId: user._id, role: 'OWNER', status: 'ACTIVE' },
        { organizationId: org2._id, userId: user._id, role: 'OWNER', status: 'ACTIVE' },
      ]);
      const project = await ProjectModel.create({
        organizationId: org1._id,
        name: 'Core API',
        slug: 'core-api',
        createdBy: user._id,
      });

      const ts = new Date('2026-12-10T12:00:00.000Z');
      const finding = await VulnerabilityFindingModel.create({
        organizationId: org1._id,
        projectId: project._id,
        branchKey: 'main',
        fingerprint: 'a'.repeat(64),
        scanner: { scannerName: 'semgrep', scannerVersion: '1.0.0' },
        ruleId: 'js.sql-injection',
        category: 'SAST',
        severity: Severity.CRITICAL,
        title: '=SQL Injection',
        description: 'Unsanitized query',
        location: { filePath: 'src/db.ts', startLine: 10 },
        firstSeenAt: ts,
        lastSeenAt: ts,
        status: 'OPEN',
      });

      const service = createReportService({ now: () => new Date('2026-12-12T12:00:00.000Z') });

      const csvRep = await service.generateReport(user._id.toString(), org1._id.toString(), {
        reportType: 'VULNERABILITY_EXPORT',
        format: 'CSV',
        fromDate: new Date('2026-12-01T00:00:00.000Z'),
        toDate: new Date('2026-12-12T23:59:59.000Z'),
      });
      expect(csvRep.recordCount).toBe(1);

      const downloaded = await service.downloadReport(
        user._id.toString(),
        org1._id.toString(),
        csvRep.id
      );
      expect(downloaded.buffer.toString('utf8')).toContain("'=SQL Injection");

      // Cross-org download must fail with 404
      await expect(
        service.downloadReport(user._id.toString(), org2._id.toString(), csvRep.id)
      ).rejects.toMatchObject({ code: 'REPORT_NOT_FOUND' });

      const jsonPosture = await service.generateReport(user._id.toString(), org1._id.toString(), {
        reportType: 'ORGANIZATION_POSTURE',
        format: 'JSON',
      });
      const postureDl = await service.downloadReport(
        user._id.toString(),
        org1._id.toString(),
        jsonPosture.id
      );
      const parsed = JSON.parse(postureDl.buffer.toString('utf8')) as {
        schemaVersion: string;
        trends: Array<{ date: string; newFindingsCount: number }>;
      };
      expect(parsed.schemaVersion).toBe('1.0.0');
      expect(parsed.trends.some((t) => t.date === '2026-12-10' && t.newFindingsCount === 1)).toBe(
        true
      );
      expect(finding._id).toBeDefined();

      const auditEvents = await PolicyAuditLogModel.find({
        organizationId: org1._id,
        action: { $in: ['REPORT_GENERATED', 'REPORT_DOWNLOADED'] },
      }).lean();
      expect(auditEvents.length).toBeGreaterThanOrEqual(4);
    });
  }
);
