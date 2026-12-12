import express from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import {
  buildDefaultOrganizationPolicyValues,
  resolveEffectiveSecurityPolicy,
  toOrganizationSecurityPolicyView,
  toProjectPolicyOverrideView,
} from '@vibeshield/database';
import { Severity } from '@vibeshield/types';
import {
  computeNextScheduledRunAt,
  evaluatePostScanPolicy,
  evaluatePreQueuePolicy,
} from '../modules/policies/policy-evaluation.service.js';
import {
  createOrganizationPolicyRouter,
  createProjectPolicyAndScheduleRouter,
} from '../modules/policies/policy.routes.js';
import type { PolicyService } from '../modules/policies/policy.service.js';
import {
  updateOrganizationPolicySchema,
  updateProjectScheduleSchema,
} from '../modules/policies/policy.schemas.js';
import { errorHandler } from '../middlewares/error-handler.js';

describe('Security Policies — Unit & Route Authorization Tests', () => {
  it('provides backwards-compatible default organization policy values', () => {
    const defaults = buildDefaultOrganizationPolicyValues();
    expect(defaults.version).toBe(1);
    expect(defaults.isDefault).toBe(true);
    expect(defaults.enforcementMode).toBe('ENFORCED');
    expect(defaults.scanners.enabled).toEqual({
      semgrep: true,
      gitleaks: true,
      trivy: true,
      osv: true,
    });
    expect(defaults.scanners.required).toEqual({
      semgrep: true,
      gitleaks: true,
      trivy: true,
      osv: true,
    });

    const view = toOrganizationSecurityPolicyView('507f1f77bcf86cd799439011', null);
    expect(view.organizationId).toBe('507f1f77bcf86cd799439011');
    expect(view.isDefault).toBe(true);
  });

  it('validates policy & schedule schemas including timezone and weekly dayOfWeek', () => {
    const invalidPolicy = updateOrganizationPolicySchema.safeParse({
      scanners: {
        enabled: { semgrep: false, gitleaks: false, trivy: false, osv: false },
        required: { semgrep: false, gitleaks: false, trivy: false, osv: false },
      },
      severity: {
        minimumAlertSeverity: Severity.LOW,
        blockingSeverity: Severity.CRITICAL,
        thresholds: { CRITICAL: null, HIGH: null, MEDIUM: null, LOW: null },
      },
      scan: {
        allowedTriggerSources: ['manual'],
        defaultBranchOnly: false,
        maxScansPerHour: null,
        maxConcurrentScans: null,
        failureHandling: 'FAIL_CLOSED',
        staleScanThresholdDays: 14,
      },
      enforcementMode: 'ENFORCED',
      mandatoryRestrictions: {
        lockScanners: false,
        lockDefaultBranchOnly: false,
        lockAllowedTriggerSources: false,
        lockBlockingSeverity: false,
        lockEnforcementMode: false,
      },
    });
    expect(invalidPolicy.success).toBe(false);

    expect(
      updateProjectScheduleSchema.safeParse({
        enabled: true,
        frequency: 'WEEKLY',
        dayOfWeek: null,
        timeOfDay: '02:00',
        timezone: 'UTC',
        branch: null,
      }).success
    ).toBe(false);

    expect(
      updateProjectScheduleSchema.safeParse({
        enabled: true,
        frequency: 'DAILY',
        dayOfWeek: null,
        timeOfDay: '02:00',
        timezone: 'Invalid/Timezone',
        branch: null,
      }).success
    ).toBe(false);

    expect(
      updateProjectScheduleSchema.safeParse({
        enabled: true,
        frequency: 'WEEKLY',
        dayOfWeek: 1,
        timeOfDay: '02:30',
        timezone: 'America/New_York',
        branch: 'main',
      }).success
    ).toBe(true);
  });

  it('enforces mandatory organization restrictions over project overrides and clamps numeric limits', () => {
    const orgId = '507f1f77bcf86cd799439011';
    const projectId = '507f1f77bcf86cd799439022';
    const orgPolicy = toOrganizationSecurityPolicyView(orgId, null);
    orgPolicy.scanners.enabled.osv = false;
    orgPolicy.scanners.required.osv = false;
    orgPolicy.scanners.required.semgrep = true;
    orgPolicy.scan.defaultBranchOnly = true;
    orgPolicy.scan.maxScansPerHour = 10;
    orgPolicy.scan.maxConcurrentScans = 2;
    orgPolicy.mandatoryRestrictions.lockScanners = true;
    orgPolicy.mandatoryRestrictions.lockDefaultBranchOnly = true;
    orgPolicy.mandatoryRestrictions.lockEnforcementMode = true;
    orgPolicy.mandatoryRestrictions.lockBlockingSeverity = true;

    const override = toProjectPolicyOverrideView(orgId, projectId, null);
    override.hasOverrides = true;
    override.version = 2;
    override.scanners = { enabled: { semgrep: false, osv: true } };
    override.scan = { defaultBranchOnly: false, maxScansPerHour: 50, maxConcurrentScans: 1 };
    override.enforcementMode = 'WARNING';
    override.severity = { blockingSeverity: null };

    const effective = resolveEffectiveSecurityPolicy(orgPolicy, override);
    expect(effective.scanners.enabled.semgrep).toBe(true);
    expect(effective.scanners.enabled.osv).toBe(false);
    expect(effective.scan.defaultBranchOnly).toBe(true);
    expect(effective.scan.maxScansPerHour).toBe(10);
    expect(effective.scan.maxConcurrentScans).toBe(1);
    expect(effective.enforcementMode).toBe('ENFORCED');
    expect(effective.severity.blockingSeverity).toBe(Severity.CRITICAL);
  });

  it('evaluates pre-queue and post-scan policies in ENFORCED and WARNING modes', () => {
    const orgPolicy = toOrganizationSecurityPolicyView('507f1f77bcf86cd799439011', null);
    orgPolicy.scan.allowedTriggerSources = ['manual'];
    orgPolicy.scan.defaultBranchOnly = true;
    orgPolicy.scan.maxScansPerHour = 2;
    orgPolicy.scan.maxConcurrentScans = 1;
    const effective = resolveEffectiveSecurityPolicy(orgPolicy, null);

    const rejected = evaluatePreQueuePolicy({
      policy: effective,
      triggerSource: 'webhook',
      requestedRef: 'feature/x',
      defaultBranch: 'main',
      scansInLastHour: 2,
      activeScanCount: 1,
    });
    expect(rejected.status).toBe('VIOLATED');
    expect(rejected.allowedToQueue).toBe(false);
    expect(rejected.violations.map((v) => v.code)).toEqual([
      'DISALLOWED_TRIGGER_SOURCE',
      'DEFAULT_BRANCH_REQUIRED',
      'SCAN_FREQUENCY_LIMIT_EXCEEDED',
      'SCAN_CONCURRENCY_LIMIT_EXCEEDED',
    ]);

    const warningEffective = { ...effective, enforcementMode: 'WARNING' as const };
    const warned = evaluatePreQueuePolicy({
      policy: warningEffective,
      triggerSource: 'webhook',
      requestedRef: 'main',
      defaultBranch: 'main',
      scansInLastHour: 0,
      activeScanCount: 0,
    });
    expect(warned.status).toBe('WARNING');
    expect(warned.allowedToQueue).toBe(true);

    // Required scanner failure never reports COMPLIANT even in WARNING mode
    const postFailed = evaluatePostScanPolicy({
      policy: warningEffective,
      stages: [
        {
          scannerName: 'semgrep',
          category: 'SAST',
          status: 'FAILED',
          scannerVersion: null,
          startedAt: null,
          finishedAt: null,
          findingCount: 0,
          failureCode: 'SCANNER_ERROR',
        },
      ],
      findingSummary: {
        totalFindings: 0,
        criticalCount: 0,
        highCount: 0,
        mediumCount: 0,
        lowCount: 0,
        infoCount: 0,
      },
    });
    expect(postFailed.status).toBe('VIOLATED');
    expect(postFailed.violations.some((v) => v.code === 'REQUIRED_SCANNER_FAILED')).toBe(true);
  });

  it('computes timezone-aware next scheduled run timestamps for DAILY and WEEKLY schedules', () => {
    const nextDaily = computeNextScheduledRunAt({
      frequency: 'DAILY',
      dayOfWeek: null,
      timeOfDay: '14:30',
      timezone: 'UTC',
      fromDate: new Date('2026-12-12T10:00:00.000Z'),
    });
    expect(nextDaily.toISOString()).toBe('2026-12-12T14:30:00.000Z');

    const nextWeekly = computeNextScheduledRunAt({
      frequency: 'WEEKLY',
      dayOfWeek: 1, // Monday
      timeOfDay: '09:00',
      timezone: 'America/New_York',
      fromDate: new Date('2026-12-12T15:00:00.000Z'), // Saturday
    });
    expect(nextWeekly.getUTCDay()).toBe(1);
    expect(nextWeekly.getTime()).toBeGreaterThan(new Date('2026-12-12T15:00:00.000Z').getTime());
  });

  it('enforces OWNER/ADMIN RBAC on organization policy updates and MEMBER/VIEWER restrictions', async () => {
    const orgId = '507f1f77bcf86cd799439011';
    const projectId = '507f1f77bcf86cd799439022';
    let currentRole: 'OWNER' | 'ADMIN' | 'MEMBER' | 'VIEWER' = 'VIEWER';

    const mockPolicyService: PolicyService = {
      getOrganizationPolicy: vi.fn(async () => toOrganizationSecurityPolicyView(orgId, null)),
      updateOrganizationPolicy: vi.fn(async () => toOrganizationSecurityPolicyView(orgId, null)),
      getProjectEffectivePolicy: vi.fn(async () => ({
        organizationPolicy: toOrganizationSecurityPolicyView(orgId, null),
        projectOverride: toProjectPolicyOverrideView(orgId, projectId, null),
        effectivePolicy: resolveEffectiveSecurityPolicy(
          toOrganizationSecurityPolicyView(orgId, null),
          null
        ),
      })),
      updateProjectPolicyOverride: vi.fn(async () => ({
        organizationPolicy: toOrganizationSecurityPolicyView(orgId, null),
        projectOverride: toProjectPolicyOverrideView(orgId, projectId, null),
        effectivePolicy: resolveEffectiveSecurityPolicy(
          toOrganizationSecurityPolicyView(orgId, null),
          null
        ),
      })),
      evaluatePolicy: vi.fn(),
      getProjectSchedule: vi.fn(),
      updateProjectSchedule: vi.fn(),
      listPolicyAuditLogs: vi.fn(async () => []),
    };

    const app = express();
    app.use(express.json());
    app.use((req, _res, next) => {
      req.auth = {
        user: {
          id: '507f1f77bcf86cd799439099',
          email: 'u@test.com',
          displayName: 'Test User',
          createdAt: new Date(),
        },
        sessionId: 'sess-1',
      };
      next();
    });
    const requireOrgMembership: express.RequestHandler = (req, _res, next) => {
      req.organizationAuth = {
        organization: { id: orgId, name: 'Org', slug: 'org' },
        membership: { id: 'm1', role: currentRole, status: 'ACTIVE' },
      };
      next();
    };
    app.use(
      '/organizations/:organizationId/policies',
      createOrganizationPolicyRouter({ requireOrgMembership, policyService: mockPolicyService })
    );
    app.use(
      '/organizations/:organizationId/projects/:projectId',
      createProjectPolicyAndScheduleRouter({
        requireOrgMembership,
        policyService: mockPolicyService,
      })
    );
    app.use(errorHandler);

    // VIEWER can read org policy
    const getRes = await request(app).get(`/organizations/${orgId}/policies`);
    expect(getRes.status).toBe(200);

    // VIEWER & MEMBER cannot update org policy
    for (const role of ['VIEWER', 'MEMBER'] as const) {
      currentRole = role;
      const putRes = await request(app)
        .put(`/organizations/${orgId}/policies`)
        .send(buildDefaultOrganizationPolicyValues());
      expect(putRes.status).toBe(403);
    }

    // OWNER can update org policy
    currentRole = 'OWNER';
    const ownerPutRes = await request(app).put(`/organizations/${orgId}/policies`).send({
      scanners: buildDefaultOrganizationPolicyValues().scanners,
      severity: buildDefaultOrganizationPolicyValues().severity,
      scan: buildDefaultOrganizationPolicyValues().scan,
      enforcementMode: 'ENFORCED',
      mandatoryRestrictions: buildDefaultOrganizationPolicyValues().mandatoryRestrictions,
    });
    expect(ownerPutRes.status).toBe(200);

    // VIEWER cannot update project schedule
    currentRole = 'VIEWER';
    const schedForbidden = await request(app)
      .put(`/organizations/${orgId}/projects/${projectId}/schedule`)
      .send({
        enabled: true,
        frequency: 'DAILY',
        dayOfWeek: null,
        timeOfDay: '02:00',
        timezone: 'UTC',
        branch: null,
      });
    expect(schedForbidden.status).toBe(403);
  });
});
