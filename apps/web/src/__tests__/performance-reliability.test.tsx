// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '@/App';
import { downloadSecurityReport } from '@/services/security.service';
import { useAuthStore } from '@/stores/auth-store';

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

function renderWithQuery(initialEntries: string[]) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={initialEntries}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe('@vibeshield/web Performance & Reliability', () => {
  beforeEach(() => {
    useAuthStore.getState().clearSession();
    useAuthStore
      .getState()
      .setSession(
        { id: 'u1', email: 'alex@vibeshield.dev', displayName: 'Alex Rivera' },
        'valid-token'
      );
  });

  afterEach(() => {
    vi.useRealTimers();
    cleanup();
    vi.restoreAllMocks();
  });

  it('eliminates N+1 per-row /github and /scans API requests on ProjectsPage using posture summary', async () => {
    const requestedUrls: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input.toString();
        requestedUrls.push(url);

        if (url.endsWith('/organizations')) {
          return new Response(
            JSON.stringify({
              organizations: [
                {
                  id: 'org-1',
                  name: 'Acme Security',
                  slug: 'acme',
                  role: 'OWNER',
                  createdBy: 'u1',
                  createdAt: '2026-12-01T00:00:00Z',
                  updatedAt: '2026-12-01T00:00:00Z',
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.includes('/organizations/org-1/projects')) {
          return new Response(
            JSON.stringify({
              projects: [
                {
                  id: 'p1',
                  organizationId: 'org-1',
                  name: 'API Gateway',
                  slug: 'api-gateway',
                  description: null,
                  createdBy: 'u1',
                  archivedAt: null,
                  createdAt: '2026-12-01T00:00:00Z',
                  updatedAt: '2026-12-01T00:00:00Z',
                },
                {
                  id: 'p2',
                  organizationId: 'org-1',
                  name: 'Billing Worker',
                  slug: 'billing-worker',
                  description: null,
                  createdBy: 'u1',
                  archivedAt: null,
                  createdAt: '2026-12-01T00:00:00Z',
                  updatedAt: '2026-12-01T00:00:00Z',
                },
              ],
              pagination: { page: 1, limit: 25, total: 2, totalPages: 1 },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.includes('/organizations/org-1/security-posture')) {
          return new Response(
            JSON.stringify({
              posture: {
                organizationId: 'org-1',
                generatedAt: '2026-12-11T00:00:00Z',
                limits: {
                  maxProjectsEvaluated: 50,
                  recentScansLimit: 10,
                  outdatedScanThresholdDays: 14,
                  projectsTruncated: false,
                },
                summary: {
                  totalActiveProjects: 2,
                  connectedRepositoriesCount: 2,
                  scannedProjectsCount: 1,
                  totalOpenFindings: 0,
                  criticalAndHighOpen: 0,
                  riskLevel: 'CLEAN',
                },
                openFindingsBySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
                openFindingsByCategory: { SAST: 0, SECRET: 0, SCA: 0, IAC: 0 },
                scanHealth: {
                  latestScan: null,
                  projectsWithFailedLatestScan: 0,
                  projectsWithOutdatedScan: 0,
                  projectsWithNoScans: 1,
                },
                projects: [
                  {
                    projectId: 'p1',
                    name: 'API Gateway',
                    slug: 'api-gateway',
                    repositoryFullName: 'acme/api-gateway',
                    effectiveConnectionStatus: 'CONNECTED',
                    latestScan: null,
                    isScanOutdated: false,
                    openFindings: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
                  },
                  {
                    projectId: 'p2',
                    name: 'Billing Worker',
                    slug: 'billing-worker',
                    repositoryFullName: 'acme/billing-worker',
                    effectiveConnectionStatus: 'CONNECTED',
                    latestScan: null,
                    isScanOutdated: false,
                    openFindings: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
                  },
                ],
                recentScans: [],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        return new Response(JSON.stringify({ unreadCount: 0, notifications: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );

    renderWithQuery(['/projects']);

    expect(await screen.findByText('acme/api-gateway')).toBeInTheDocument();
    expect(await screen.findByText('acme/billing-worker')).toBeInTheDocument();

    expect(requestedUrls.some((u) => u.includes('/github'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('/scans'))).toBe(false);
  });

  it('debounces rapid scanner filter typing on FindingsPage', async () => {
    const findingsUrls: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.includes('/findings')) {
          findingsUrls.push(url);
          return new Response(JSON.stringify({ findings: [], total: 0, limit: 25, offset: 0 }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.endsWith('/organizations')) {
          return new Response(
            JSON.stringify({
              organizations: [
                {
                  id: 'org-1',
                  name: 'Acme Security',
                  slug: 'acme',
                  role: 'OWNER',
                  createdBy: 'u1',
                  createdAt: '2026-12-01T00:00:00Z',
                  updatedAt: '2026-12-01T00:00:00Z',
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (url.includes('/organizations/org-1/projects')) {
          return new Response(
            JSON.stringify({
              projects: [
                {
                  id: 'p1',
                  organizationId: 'org-1',
                  name: 'API Gateway',
                  slug: 'api-gateway',
                  description: null,
                  createdBy: 'u1',
                  archivedAt: null,
                  createdAt: '2026-12-01T00:00:00Z',
                  updatedAt: '2026-12-01T00:00:00Z',
                },
              ],
              pagination: { page: 1, limit: 50, total: 1, totalPages: 1 },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ unreadCount: 0 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );

    renderWithQuery(['/findings']);
    const scannerInput = await screen.findByLabelText('Filter by scanner');
    const initialCalls = findingsUrls.length;

    vi.useFakeTimers();
    fireEvent.change(scannerInput, { target: { value: 't' } });
    fireEvent.change(scannerInput, { target: { value: 'tr' } });
    fireEvent.change(scannerInput, { target: { value: 'tri' } });
    fireEvent.change(scannerInput, { target: { value: 'trivy' } });

    expect(findingsUrls.length).toBe(initialCalls);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(300);
    });

    expect(findingsUrls.length).toBe(initialCalls + 1);
    expect(findingsUrls[findingsUrls.length - 1]).toContain('scannerName=trivy');
  });

  it('refreshes expired token on downloadSecurityReport 401 and retries once', async () => {
    let downloadCalls = 0;
    let refreshCalls = 0;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.endsWith('/auth/refresh')) {
          refreshCalls += 1;
          return new Response(JSON.stringify({ accessToken: 'fresh-token' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/reports/rep-1/download')) {
          downloadCalls += 1;
          if (downloadCalls === 1) {
            return new Response(JSON.stringify({ error: { code: 'UNAUTHORIZED' } }), {
              status: 401,
              headers: { 'Content-Type': 'application/json' },
            });
          }
          return new Response('id,severity\nf1,HIGH\n', {
            status: 200,
            headers: {
              'Content-Type': 'text/csv',
              'Content-Disposition': 'attachment; filename="report.csv"',
            },
          });
        }
        return new Response(null, { status: 404 });
      })
    );

    const res = await downloadSecurityReport('org-1', 'rep-1', 'expired-token');
    expect(refreshCalls).toBe(1);
    expect(downloadCalls).toBe(2);
    expect(res.filename).toBe('report.csv');
  });
});
