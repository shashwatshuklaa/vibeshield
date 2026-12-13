import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  buildDefaultOrganizationPolicyValues,
  connectDatabase,
  disconnectDatabase,
  GitHubInstallationModel,
  OrganizationMembershipModel,
  OrganizationModel,
  OrganizationSecurityPolicyModel,
  PolicyAuditLogModel,
  ProjectModel,
  ProjectPolicyOverrideModel,
  ProjectRepositoryConnectionModel,
  ProjectScanScheduleModel,
  ScanDispatchOutboxModel,
  ScanModel,
  UserModel,
} from '@vibeshield/database';
import { createPolicyService } from '../modules/policies/policy.service.js';
import { createScanScheduleDispatcher } from '../modules/policies/scan-schedule-dispatcher.js';
import { createScanService } from '../modules/scans/scan.service.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

describe.skipIf(!REPLICA_URI)(
  'Security Policies & Scheduled Scans — Real MongoDB Integration Tests',
  () => {
    beforeAll(async () => {
      await connectDatabase(REPLICA_URI!, { serverSelectionTimeoutMS: 10_000 });
      await Promise.all([
        UserModel.syncIndexes(),
        OrganizationModel.syncIndexes(),
        OrganizationMembershipModel.syncIndexes(),
        ProjectModel.syncIndexes(),
        GitHubInstallationModel.syncIndexes(),
        ProjectRepositoryConnectionModel.syncIndexes(),
        OrganizationSecurityPolicyModel.syncIndexes(),
        ProjectPolicyOverrideModel.syncIndexes(),
        ProjectScanScheduleModel.syncIndexes(),
        PolicyAuditLogModel.syncIndexes(),
        ScanModel.syncIndexes(),
        ScanDispatchOutboxModel.syncIndexes(),
      ]);
    });

    beforeEach(async () => {
      await Promise.all([
        UserModel.deleteMany({}),
        OrganizationModel.deleteMany({}),
        OrganizationMembershipModel.deleteMany({}),
        ProjectModel.deleteMany({}),
        GitHubInstallationModel.deleteMany({}),
        ProjectRepositoryConnectionModel.deleteMany({}),
        OrganizationSecurityPolicyModel.deleteMany({}),
        ProjectPolicyOverrideModel.deleteMany({}),
        ProjectScanScheduleModel.deleteMany({}),
        PolicyAuditLogModel.deleteMany({}),
        ScanModel.deleteMany({}),
        ScanDispatchOutboxModel.deleteMany({}),
      ]);
    });

    afterAll(async () => {
      await disconnectDatabase();
    });

    it('enforces policy versioning, mandatory overrides, scan rejection, and idempotent schedules', async () => {
      const user = await UserModel.create({
        email: 'policy-owner@vibeshield.dev',
        displayName: 'Policy Owner',
        passwordHash: 'hash',
      });
      const org = await OrganizationModel.create({
        name: 'Policy Org',
        slug: 'policy-org',
        createdBy: user._id,
      });
      await OrganizationMembershipModel.create({
        organizationId: org._id,
        userId: user._id,
        role: 'OWNER',
        status: 'ACTIVE',
      });
      const project = await ProjectModel.create({
        organizationId: org._id,
        name: 'Policy App',
        slug: 'policy-app',
        createdBy: user._id,
      });
      const inst = await GitHubInstallationModel.create({
        organizationId: org._id,
        githubInstallationId: 9001,
        githubAppId: 99_999,
        accountId: 950_001,
        accountLogin: 'policy-org',
        accountType: 'Organization',
        repositorySelection: 'selected',
        grantedPermissions: { contents: 'read', metadata: 'read' },
        status: 'ACTIVE',
        isActive: true,
        connectedByUserId: user._id,
      });
      await ProjectRepositoryConnectionModel.create({
        organizationId: org._id,
        projectId: project._id,
        installationRecordId: inst._id,
        githubInstallationId: 9001,
        githubRepositoryId: 8001,
        ownerLogin: 'policy-org',
        repoName: 'policy-app',
        fullName: 'policy-org/policy-app',
        defaultBranch: 'main',
        isPrivate: true,
        isActive: true,
        connectedByUserId: user._id,
      });

      const policyService = createPolicyService();
      const defaults = buildDefaultOrganizationPolicyValues();

      const updated = await policyService.updateOrganizationPolicy(
        user._id.toString(),
        org._id.toString(),
        {
          scanners: defaults.scanners,
          severity: defaults.severity,
          scan: {
            ...defaults.scan,
            defaultBranchOnly: true,
          },
          enforcementMode: 'ENFORCED',
          mandatoryRestrictions: {
            ...defaults.mandatoryRestrictions,
            lockDefaultBranchOnly: true,
          },
        }
      );
      expect(updated.version).toBe(1);
      expect(updated.scan.defaultBranchOnly).toBe(true);

      // Project override attempting to disable defaultBranchOnly must be rejected
      await expect(
        policyService.updateProjectPolicyOverride(
          user._id.toString(),
          org._id.toString(),
          project._id.toString(),
          { scan: { defaultBranchOnly: false } }
        )
      ).rejects.toMatchObject({ code: 'POLICY_OVERRIDE_FORBIDDEN' });

      // Manual scan on non-default branch must be rejected before queueing
      const scanService = createScanService();
      await expect(
        scanService.createScan(user._id.toString(), org._id.toString(), project._id.toString(), {
          requestedRef: 'feature/bypass',
        })
      ).rejects.toMatchObject({ code: 'POLICY_VIOLATION' });

      // Schedule setup, due execution, and duplicate prevention
      const now = new Date('2026-12-12T10:00:00.000Z');
      await policyService.updateProjectSchedule(
        user._id.toString(),
        org._id.toString(),
        project._id.toString(),
        {
          enabled: true,
          frequency: 'DAILY',
          dayOfWeek: null,
          timeOfDay: '10:05',
          timezone: 'UTC',
          branch: null,
        }
      );

      // Move nextRunAt to past to simulate due schedule
      await ProjectScanScheduleModel.updateOne(
        { organizationId: org._id, projectId: project._id },
        { $set: { nextRunAt: new Date('2026-12-12T09:59:00.000Z') } }
      );

      const dispatcher = createScanScheduleDispatcher({ now: () => now });
      const firstPoll = await dispatcher.pollOnce();
      expect(firstPoll.enqueuedCount).toBe(1);

      const secondPoll = await dispatcher.pollOnce();
      expect(secondPoll.claimedCount).toBe(0);

      const scans = await ScanModel.find({ projectId: project._id }).lean();
      expect(scans).toHaveLength(1);
      expect(scans[0]!.triggerSource).toBe('scheduled');
      expect(scans[0]!.policySnapshot?.organizationPolicyVersion).toBe(1);

      // Disabled schedule does not enqueue new work
      await policyService.updateProjectSchedule(
        user._id.toString(),
        org._id.toString(),
        project._id.toString(),
        {
          enabled: false,
          frequency: 'DAILY',
          dayOfWeek: null,
          timeOfDay: '10:05',
          timezone: 'UTC',
          branch: null,
        }
      );
      const disabledSchedule = await ProjectScanScheduleModel.findOne({
        organizationId: org._id,
        projectId: project._id,
      }).lean();
      expect(disabledSchedule?.nextRunAt).toBeNull();

      const logs = await policyService.listPolicyAuditLogs(org._id.toString());
      expect(logs.length).toBeGreaterThanOrEqual(3);
    });
  }
);
