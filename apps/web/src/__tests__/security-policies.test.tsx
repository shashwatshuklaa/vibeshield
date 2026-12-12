// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { OrganizationSecurityPolicySection } from '@/components/policies/OrganizationSecurityPolicySection';
import { ProjectPolicyAndScheduleSection } from '@/components/policies/ProjectPolicyAndScheduleSection';
import { Severity } from '@vibeshield/types';

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

describe('Security Policies & Schedules Frontend UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders editable policy controls for OWNER and read-only notice for VIEWER', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/policies/history')) {
        return new Response(
          JSON.stringify({
            events: [
              {
                id: 'evt-1',
                organizationId: 'org-1',
                projectId: null,
                actorUserId: 'user-1',
                action: 'ORG_POLICY_UPDATED',
                previousVersion: 1,
                newVersion: 2,
                metadata: {},
                createdAt: '2026-12-12T10:00:00.000Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/policies')) {
        return new Response(
          JSON.stringify({
            policy: {
              organizationId: 'org-1',
              version: 2,
              isDefault: false,
              scanners: {
                enabled: { semgrep: true, gitleaks: true, trivy: true, osv: true },
                required: { semgrep: true, gitleaks: true, trivy: true, osv: true },
              },
              severity: {
                minimumAlertSeverity: Severity.LOW,
                blockingSeverity: Severity.CRITICAL,
                thresholds: { CRITICAL: null, HIGH: null, MEDIUM: null, LOW: null },
              },
              scan: {
                allowedTriggerSources: ['manual', 'webhook', 'scheduled', 'system'],
                defaultBranchOnly: false,
                maxScansPerHour: 10,
                maxConcurrentScans: 2,
                failureHandling: 'FAIL_CLOSED',
                staleScanThresholdDays: 14,
              },
              enforcementMode: 'ENFORCED',
              mandatoryRestrictions: {
                lockScanners: true,
                lockDefaultBranchOnly: false,
                lockAllowedTriggerSources: false,
                lockBlockingSeverity: false,
                lockEnforcementMode: false,
              },
              updatedByUserId: 'user-1',
              createdAt: '2026-12-12T09:00:00.000Z',
              updatedAt: '2026-12-12T10:00:00.000Z',
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const { rerender } = renderWithQuery(
      <OrganizationSecurityPolicySection organizationId="org-1" actorRole="OWNER" />
    );

    await waitFor(() => {
      expect(screen.getByText('Organization Security Policy')).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: 'Save Security Policy' })).toBeInTheDocument();
    expect(screen.getByText('ORG_POLICY_UPDATED')).toBeInTheDocument();

    rerender(
      <QueryClientProvider
        client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
      >
        <OrganizationSecurityPolicySection organizationId="org-1" actorRole="VIEWER" />
      </QueryClientProvider>
    );

    await waitFor(() => {
      expect(screen.getByText(/Read-only view:/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole('button', { name: 'Save Security Policy' })).not.toBeInTheDocument();
  });

  it('renders inherited defaults, locked restrictions, and schedule status on project page', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/policy')) {
        return new Response(
          JSON.stringify({
            organizationPolicy: {
              organizationId: 'org-1',
              version: 3,
              isDefault: false,
              scanners: {
                enabled: { semgrep: true, gitleaks: true, trivy: true, osv: true },
                required: { semgrep: true, gitleaks: true, trivy: true, osv: true },
              },
              severity: {
                minimumAlertSeverity: Severity.LOW,
                blockingSeverity: Severity.CRITICAL,
                thresholds: { CRITICAL: null, HIGH: null, MEDIUM: null, LOW: null },
              },
              scan: {
                allowedTriggerSources: ['manual', 'scheduled'],
                defaultBranchOnly: true,
                maxScansPerHour: null,
                maxConcurrentScans: null,
                failureHandling: 'FAIL_CLOSED',
                staleScanThresholdDays: 14,
              },
              enforcementMode: 'ENFORCED',
              mandatoryRestrictions: {
                lockScanners: true,
                lockDefaultBranchOnly: true,
                lockAllowedTriggerSources: false,
                lockBlockingSeverity: true,
                lockEnforcementMode: true,
              },
              updatedByUserId: null,
              createdAt: null,
              updatedAt: null,
            },
            projectOverride: {
              organizationId: 'org-1',
              projectId: 'proj-1',
              version: 0,
              hasOverrides: false,
              scanners: {},
              severity: {},
              scan: {},
              updatedByUserId: null,
              createdAt: null,
              updatedAt: null,
            },
            effectivePolicy: {
              organizationId: 'org-1',
              projectId: 'proj-1',
              organizationPolicyVersion: 3,
              projectOverrideVersion: null,
              scanners: {
                enabled: { semgrep: true, gitleaks: true, trivy: true, osv: true },
                required: { semgrep: true, gitleaks: true, trivy: true, osv: true },
              },
              severity: {
                minimumAlertSeverity: Severity.LOW,
                blockingSeverity: Severity.CRITICAL,
                thresholds: { CRITICAL: null, HIGH: null, MEDIUM: null, LOW: null },
              },
              scan: {
                allowedTriggerSources: ['manual', 'scheduled'],
                defaultBranchOnly: true,
                maxScansPerHour: null,
                maxConcurrentScans: null,
                failureHandling: 'FAIL_CLOSED',
                staleScanThresholdDays: 14,
              },
              enforcementMode: 'ENFORCED',
              mandatoryRestrictions: {
                lockScanners: true,
                lockDefaultBranchOnly: true,
                lockAllowedTriggerSources: false,
                lockBlockingSeverity: true,
                lockEnforcementMode: true,
              },
              overriddenFields: [],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/schedule')) {
        return new Response(
          JSON.stringify({
            schedule: {
              id: 'sched-1',
              organizationId: 'org-1',
              projectId: 'proj-1',
              enabled: true,
              frequency: 'DAILY',
              dayOfWeek: null,
              timeOfDay: '02:00',
              timezone: 'UTC',
              branch: null,
              nextRunAt: '2026-12-13T02:00:00.000Z',
              lastRunAt: '2026-12-12T02:00:00.000Z',
              lastScanId: 'scan-1',
              lastRunStatus: 'ENQUEUED',
              lastRunMessage: 'Enqueued scheduled scan for main',
              updatedByUserId: null,
              createdAt: null,
              updatedAt: null,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithQuery(
      <ProjectPolicyAndScheduleSection
        organizationId="org-1"
        projectId="proj-1"
        actorRole="MEMBER"
      />
    );

    await waitFor(() => {
      expect(screen.getByText('Effective Security Policy')).toBeInTheDocument();
    });
    expect(screen.getByText('Locked by Org')).toBeInTheDocument();
    expect(screen.getByText('Scheduled Scans')).toBeInTheDocument();
    expect(screen.getByText(/Last execution: ENQUEUED/)).toBeInTheDocument();
  });
});
