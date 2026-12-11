// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ScanLifecycleStatusValue, ScanTriggerSourceValue, Severity } from '@vibeshield/types';
import { AppRoutes } from '@/App';
import { useAuthStore } from '@/stores/auth-store';
import type { OrganizationRole, OrganizationSecurityPosture } from '@/types/api';

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

function makePosture(
  overrides: Partial<OrganizationSecurityPosture> = {}
): OrganizationSecurityPosture {
  return {
    organizationId: 'org-1',
    generatedAt: '2026-12-11T00:05:00Z',
    limits: {
      maxProjectsEvaluated: 50,
      recentScansLimit: 10,
      outdatedScanThresholdDays: 14,
      projectsTruncated: false,
    },
    summary: {
      totalActiveProjects: 2,
      connectedRepositoriesCount: 1,
      scannedProjectsCount: 1,
      totalOpenFindings: 5,
      criticalAndHighOpen: 3,
      riskLevel: 'CRITICAL',
    },
    openFindingsBySeverity: {
      [Severity.CRITICAL]: 1,
      [Severity.HIGH]: 2,
      [Severity.MEDIUM]: 2,
      [Severity.LOW]: 0,
      [Severity.INFO]: 0,
    },
    openFindingsByCategory: {
      SAST: 3,
      SECRET: 1,
      SCA: 1,
      IAC: 0,
    },
    scanHealth: {
      latestScan: {
        id: 'scan-1',
        projectId: 'proj-1',
        projectName: 'Payments API',
        projectSlug: 'payments-api',
        requestedRef: 'main',
        resolvedCommitSha: 'a'.repeat(40),
        triggerSource: ScanTriggerSourceValue.MANUAL,
        status: ScanLifecycleStatusValue.FAILED,
        queuedAt: '2026-12-11T00:00:00Z',
        startedAt: '2026-12-11T00:00:05Z',
        completedAt: null,
        failedAt: '2026-12-11T00:01:05Z',
        cancelledAt: null,
        failureCode: 'SCANNER_EXECUTION_FAILED',
        findingSummary: null,
      },
      projectsWithFailedLatestScan: 1,
      projectsWithOutdatedScan: 1,
      projectsWithNoScans: 1,
    },
    projects: [
      {
        projectId: 'proj-1',
        name: 'Payments API',
        slug: 'payments-api',
        repositoryFullName: 'acme/payments-api',
        effectiveConnectionStatus: 'CONNECTED',
        latestScan: {
          id: 'scan-1',
          status: ScanLifecycleStatusValue.FAILED,
          requestedRef: 'main',
          triggerSource: ScanTriggerSourceValue.MANUAL,
          queuedAt: '2026-12-11T00:00:00Z',
          completedAt: null,
          failedAt: '2026-12-11T00:01:05Z',
          cancelledAt: null,
          failureCode: 'SCANNER_EXECUTION_FAILED',
        },
        isScanOutdated: true,
        openFindings: { total: 5, critical: 1, high: 2, medium: 2, low: 0, info: 0 },
      },
      {
        projectId: 'proj-2',
        name: 'Billing Worker',
        slug: 'billing-worker',
        repositoryFullName: null,
        effectiveConnectionStatus: null,
        latestScan: null,
        isScanOutdated: true,
        openFindings: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      },
    ],
    recentScans: [
      {
        id: 'scan-1',
        projectId: 'proj-1',
        projectName: 'Payments API',
        projectSlug: 'payments-api',
        requestedRef: 'main',
        resolvedCommitSha: 'a'.repeat(40),
        triggerSource: ScanTriggerSourceValue.MANUAL,
        status: ScanLifecycleStatusValue.FAILED,
        queuedAt: '2026-12-11T00:00:00Z',
        startedAt: '2026-12-11T00:00:05Z',
        completedAt: null,
        failedAt: '2026-12-11T00:01:05Z',
        cancelledAt: null,
        failureCode: 'SCANNER_EXECUTION_FAILED',
        findingSummary: null,
      },
    ],
    ...overrides,
  };
}

function renderOverview(role: OrganizationRole = 'MEMBER') {
  useAuthStore
    .getState()
    .setSession(
      { id: 'u1', email: 'alex@vibeshield.dev', displayName: 'Alex Rivera' },
      'in-memory-token'
    );
  useAuthStore.getState().setSelectedOrganizationId('org-1');

  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return {
    role,
    ...render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={['/']}>
          <AppRoutes />
        </MemoryRouter>
      </QueryClientProvider>
    ),
  };
}

function createFetchMock(role: OrganizationRole, postureHandler: () => Promise<Response>) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input.toString();

    if (url.endsWith('/organizations')) {
      return new Response(
        JSON.stringify({
          organizations: [
            {
              id: 'org-1',
              name: 'Acme Security',
              slug: 'acme-security',
              role,
              createdBy: 'u1',
              createdAt: '2026-12-01T00:00:00Z',
              updatedAt: '2026-12-01T00:00:00Z',
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/security-posture')) {
      return postureHandler();
    }

    return new Response(JSON.stringify({ message: `Unhandled URL: ${url}` }), { status: 404 });
  });
}

describe('Organization-Wide Security Posture Dashboard (Task 108)', () => {
  beforeEach(() => {
    useAuthStore.getState().clearSession();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders organization-wide summary cards, project posture table, failed/outdated indicators, and recent scan activity', async () => {
    vi.stubGlobal(
      'fetch',
      createFetchMock(
        'MEMBER',
        async () =>
          new Response(JSON.stringify({ posture: makePosture() }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
      )
    );

    renderOverview('MEMBER');

    expect(await screen.findByText('Organization Security Posture')).toBeInTheDocument();
    expect(screen.getByText('CRITICAL RISK')).toBeInTheDocument();
    expect(screen.getByText('1 with connected repos')).toBeInTheDocument();
    expect(screen.getByText('1 Critical · 2 High')).toBeInTheDocument();
    expect(screen.getByText('1 failed')).toBeInTheDocument();

    // Project posture table rows (with and without scans)
    expect(screen.getByText('Payments API')).toBeInTheDocument();
    expect(screen.getByText('acme/payments-api')).toBeInTheDocument();
    expect(screen.getByText('OUTDATED')).toBeInTheDocument();
    expect(screen.getByText('Billing Worker')).toBeInTheDocument();
    expect(screen.getByText('No scans yet')).toBeInTheDocument();

    // Category breakdown
    expect(screen.getByText('SAST')).toBeInTheDocument();
    expect(screen.getByText('SECRET')).toBeInTheDocument();
  });

  it('renders empty states for an organization with no projects or scans, respecting VIEWER vs MEMBER CTAs', async () => {
    const emptyPosture = makePosture({
      summary: {
        totalActiveProjects: 0,
        connectedRepositoriesCount: 0,
        scannedProjectsCount: 0,
        totalOpenFindings: 0,
        criticalAndHighOpen: 0,
        riskLevel: 'CLEAN',
      },
      openFindingsBySeverity: {
        [Severity.CRITICAL]: 0,
        [Severity.HIGH]: 0,
        [Severity.MEDIUM]: 0,
        [Severity.LOW]: 0,
        [Severity.INFO]: 0,
      },
      openFindingsByCategory: { SAST: 0, SECRET: 0, SCA: 0, IAC: 0 },
      scanHealth: {
        latestScan: null,
        projectsWithFailedLatestScan: 0,
        projectsWithOutdatedScan: 0,
        projectsWithNoScans: 0,
      },
      projects: [],
      recentScans: [],
    });

    vi.stubGlobal(
      'fetch',
      createFetchMock(
        'VIEWER',
        async () =>
          new Response(JSON.stringify({ posture: emptyPosture }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
      )
    );

    renderOverview('VIEWER');

    expect(await screen.findByText('No active projects in this organization')).toBeInTheDocument();
    expect(screen.getByText('No open findings recorded')).toBeInTheDocument();
    expect(screen.getByText('No scans recorded')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Create Project/i })).not.toBeInTheDocument();

    cleanup();
    vi.stubGlobal(
      'fetch',
      createFetchMock(
        'MEMBER',
        async () =>
          new Response(JSON.stringify({ posture: emptyPosture }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
      )
    );
    renderOverview('MEMBER');
    expect(await screen.findByRole('link', { name: /Create Project/i })).toBeInTheDocument();
  });

  it('shows loading state, error state, and recovers on retry', async () => {
    let attempt = 0;
    vi.stubGlobal(
      'fetch',
      createFetchMock('ADMIN', async () => {
        attempt += 1;
        if (attempt === 1) {
          return new Response(
            JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: 'Posture query failed' } }),
            { status: 500, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ posture: makePosture() }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );

    renderOverview('ADMIN');

    expect(await screen.findByText('Posture query failed')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));

    await waitFor(() => {
      expect(screen.getByText('Organization Security Posture')).toBeInTheDocument();
    });
  });
});
