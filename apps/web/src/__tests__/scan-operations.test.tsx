// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FindingCategoryValue,
  ScanFailureCodeValue,
  ScanLifecycleStatusValue,
  ScanTriggerSourceValue,
} from '@vibeshield/types';
import { AppRoutes } from '@/App';
import { useAuthStore } from '@/stores/auth-store';
import type { PublicScanRecord } from '@/types/api';

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

function makeScan(overrides: Partial<PublicScanRecord> = {}): PublicScanRecord {
  return {
    id: 'scan-1',
    organizationId: 'org-1',
    projectId: 'proj-1',
    requestedRef: 'main',
    resolvedCommitSha: 'a'.repeat(40),
    triggerSource: ScanTriggerSourceValue.MANUAL,
    status: ScanLifecycleStatusValue.COMPLETED,
    isActive: false,
    attemptCount: 1,
    maxAttempts: 3,
    scannerStages: [
      {
        scannerName: 'semgrep',
        category: FindingCategoryValue.SAST,
        status: 'COMPLETED',
        scannerVersion: '1.99.0',
        startedAt: '2026-12-11T00:00:05Z',
        finishedAt: '2026-12-11T00:00:30Z',
        findingCount: 0,
        failureCode: null,
      },
      {
        scannerName: 'trivy',
        category: FindingCategoryValue.SCA,
        status: 'FAILED',
        scannerVersion: '0.58.1',
        startedAt: '2026-12-11T00:00:05Z',
        finishedAt: '2026-12-11T00:00:40Z',
        findingCount: 0,
        failureCode: 'DB_UNAVAILABLE',
      },
      {
        scannerName: 'osv',
        category: FindingCategoryValue.SCA,
        status: 'SKIPPED',
        scannerVersion: null,
        startedAt: null,
        finishedAt: null,
        findingCount: 0,
        failureCode: null,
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
    failureCode: null,
    failureMessage: null,
    queuedAt: '2026-12-11T00:00:00Z',
    startedAt: '2026-12-11T00:00:05Z',
    completedAt: '2026-12-11T00:01:05Z',
    failedAt: null,
    cancelledAt: null,
    ...overrides,
  };
}

interface MockOptions {
  role?: 'OWNER' | 'ADMIN' | 'MEMBER' | 'VIEWER';
  repositoryAccessState?: 'CONNECTED' | 'MISSING_INSTALLATION';
  scanSequence?: PublicScanRecord[];
  onTriggerScan?: () => Promise<Response>;
  onCancelScan?: () => Promise<Response>;
}

function createScanMockFetch(options: MockOptions = {}) {
  const {
    role = 'MEMBER',
    repositoryAccessState = 'CONNECTED',
    scanSequence = [makeScan()],
    onTriggerScan,
    onCancelScan,
  } = options;
  let scanPollIndex = 0;

  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = init?.method ?? 'GET';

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

    if (url.includes('/organizations/org-1/projects/proj-1/github')) {
      return new Response(
        JSON.stringify({
          connection: {
            id: 'conn-1',
            projectId: 'proj-1',
            installationRecordId: 'inst-1',
            githubInstallationId: 12345,
            githubRepositoryId: 67890,
            ownerLogin: 'acme',
            repoName: 'checkout-api',
            fullName: 'acme/checkout-api',
            defaultBranch: 'main',
            isPrivate: true,
            repositoryAccessState,
            installationAvailability: 'AVAILABLE',
            lastSyncedAt: '2026-12-11T00:00:00Z',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (
      url.includes('/organizations/org-1/projects/proj-1/scans/scan-1/cancel') &&
      method === 'POST'
    ) {
      if (onCancelScan) return onCancelScan();
      return new Response(
        JSON.stringify({
          scan: makeScan({
            status: ScanLifecycleStatusValue.CANCELLED,
            isActive: false,
            completedAt: null,
            cancelledAt: '2026-12-11T00:00:30Z',
          }),
          message: 'Scan cancelled.',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects/proj-1/scans/scan-1/findings')) {
      return new Response(JSON.stringify({ occurrences: [], total: 0, limit: 50, offset: 0 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/organizations/org-1/projects/proj-1/scans/scan-1') && method === 'GET') {
      const idx = Math.min(scanPollIndex, scanSequence.length - 1);
      scanPollIndex += 1;
      return new Response(JSON.stringify({ scan: scanSequence[idx] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/organizations/org-1/projects/proj-1/scans') && method === 'POST') {
      if (onTriggerScan) return onTriggerScan();
      const body = JSON.parse(String(init?.body ?? '{}')) as { requestedRef?: string };
      return new Response(
        JSON.stringify({
          scan: makeScan({
            id: 'scan-created-1',
            requestedRef: body.requestedRef ?? 'main',
            status: ScanLifecycleStatusValue.QUEUED,
            isActive: true,
            startedAt: null,
            completedAt: null,
          }),
        }),
        { status: 202, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects/proj-1/scans') && method === 'GET') {
      return new Response(
        JSON.stringify({
          scans: scanSequence,
          pagination: {
            page: 1,
            limit: 25,
            total: scanSequence.length,
            totalPages: 1,
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects/proj-1/findings')) {
      return new Response(JSON.stringify({ findings: [], total: 0, limit: 50, offset: 0 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/organizations/org-1/projects/proj-1')) {
      return new Response(
        JSON.stringify({
          project: {
            id: 'proj-1',
            organizationId: 'org-1',
            name: 'Checkout API',
            slug: 'checkout-api',
            description: 'Core payment backend',
            repositoryUrl: 'https://github.com/acme/checkout-api',
            defaultBranch: 'main',
            isArchived: false,
            archivedAt: null,
            createdAt: '2026-12-01T00:00:00Z',
            updatedAt: '2026-12-10T00:00:00Z',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects')) {
      return new Response(
        JSON.stringify({
          projects: [
            {
              id: 'proj-1',
              organizationId: 'org-1',
              name: 'Checkout API',
              slug: 'checkout-api',
              description: 'Core payment backend',
              repositoryUrl: 'https://github.com/acme/checkout-api',
              defaultBranch: 'main',
              isArchived: false,
              archivedAt: null,
              createdAt: '2026-12-01T00:00:00Z',
              updatedAt: '2026-12-10T00:00:00Z',
            },
          ],
          total: 1,
          limit: 50,
          offset: 0,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/github-app/installations')) {
      return new Response(JSON.stringify({ installations: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    return new Response(JSON.stringify({ message: `Unhandled URL: ${url}` }), { status: 404 });
  });
}

function renderAuthenticatedApp(initialPath: string) {
  useAuthStore
    .getState()
    .setSession(
      { id: 'u1', email: 'alex@vibeshield.dev', displayName: 'Alex Rivera' },
      'in-memory-token'
    );
  useAuthStore.getState().setSelectedOrganizationId('org-1');
  useAuthStore.getState().setSelectedProjectId('proj-1');

  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[initialPath]}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe('Scan Operations & Scan Detail Experience (Task 107)', () => {
  beforeEach(() => {
    useAuthStore.getState().clearSession();
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('validates requestedRef, disables scan run when disconnected, and prevents duplicate submissions on ProjectDetailPage', async () => {
    let resolvePendingPost: ((res: Response) => void) | null = null;
    const mockFetch = createScanMockFetch({
      onTriggerScan: () =>
        new Promise<Response>((resolve) => {
          resolvePendingPost = resolve;
        }),
    });
    vi.stubGlobal('fetch', mockFetch);

    renderAuthenticatedApp('/projects/proj-1');

    const refInput = await screen.findByLabelText(/Branch or git ref/i);
    const runBtn = screen.getByRole('button', { name: /Run Scan/i });
    await waitFor(() => expect(runBtn).toBeEnabled());

    fireEvent.change(refInput, { target: { value: 'bad..ref' } });
    fireEvent.click(runBtn);

    expect(await screen.findByText(/Enter a valid branch or Git ref/i)).toBeInTheDocument();

    fireEvent.change(refInput, { target: { value: 'release/v2' } });
    fireEvent.click(runBtn);
    fireEvent.click(runBtn);

    await waitFor(() => {
      const postCalls = mockFetch.mock.calls.filter(
        ([u, i]) => String(u).endsWith('/scans') && i?.method === 'POST'
      );
      expect(postCalls).toHaveLength(1);
    });

    await act(async () => {
      resolvePendingPost?.(
        new Response(
          JSON.stringify({
            scan: makeScan({
              id: 'scan-1',
              requestedRef: 'release/v2',
              status: ScanLifecycleStatusValue.QUEUED,
              isActive: true,
            }),
          }),
          { status: 202, headers: { 'Content-Type': 'application/json' } }
        )
      );
    });

    expect(await screen.findByText(/Scan scan-1/i)).toBeInTheDocument();
  });

  it('disables Run Scan when repository is not connected', async () => {
    const mockFetch = createScanMockFetch({ repositoryAccessState: 'MISSING_INSTALLATION' });
    vi.stubGlobal('fetch', mockFetch);

    renderAuthenticatedApp('/projects/proj-1');

    const runBtn = await screen.findByRole('button', { name: /Run Scan/i });
    expect(runBtn).toBeDisabled();
    expect(screen.getAllByText(/acme\/checkout-api/i).length).toBeGreaterThan(0);
  });

  it('sends backend status and triggerSource filters (without offset) on ScansPage', async () => {
    const mockFetch = createScanMockFetch();
    vi.stubGlobal('fetch', mockFetch);

    renderAuthenticatedApp('/scans');

    await screen.findByText(/Scan History/i);

    fireEvent.change(screen.getByLabelText(/Filter by status/i), {
      target: { value: 'FAILED' },
    });
    fireEvent.change(screen.getByLabelText(/Filter by trigger source/i), {
      target: { value: 'manual' },
    });

    await waitFor(() => {
      const filteredCall = mockFetch.mock.calls.find(([u]) => {
        const s = String(u);
        return s.includes('status=FAILED') && s.includes('triggerSource=manual');
      });
      expect(filteredCall).toBeDefined();
      expect(String(filteredCall?.[0])).not.toContain('offset=');
    });
  });

  it('polls active scan on ScanDetailPage and stops polling once terminal', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const mockFetch = createScanMockFetch({
      scanSequence: [
        makeScan({
          status: ScanLifecycleStatusValue.IN_PROGRESS,
          isActive: true,
          completedAt: null,
        }),
        makeScan({
          status: ScanLifecycleStatusValue.COMPLETED,
          isActive: false,
        }),
      ],
    });
    vi.stubGlobal('fetch', mockFetch);

    renderAuthenticatedApp('/scans/scan-1');

    expect(await screen.findByText(/Live updates/i)).toBeInTheDocument();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3100);
    });

    await waitFor(() => {
      expect(screen.queryByText(/Live updates/i)).not.toBeInTheDocument();
    });

    const detailFetchesAfterComplete = mockFetch.mock.calls.filter(([u]) =>
      String(u).endsWith('/scans/scan-1')
    ).length;

    await act(async () => {
      await vi.advanceTimersByTimeAsync(6500);
    });

    const detailFetchesLater = mockFetch.mock.calls.filter(([u]) =>
      String(u).endsWith('/scans/scan-1')
    ).length;

    expect(detailFetchesLater).toBe(detailFetchesAfterComplete);
  });

  it('displays scanner stage statuses, failure banner, and empty occurrences state', async () => {
    const mockFetch = createScanMockFetch({
      scanSequence: [
        makeScan({
          status: ScanLifecycleStatusValue.FAILED,
          completedAt: null,
          failedAt: '2026-12-11T00:01:05Z',
          failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
          failureMessage: 'Trivy exceeded maximum container execution time.',
        }),
      ],
    });
    vi.stubGlobal('fetch', mockFetch);

    renderAuthenticatedApp('/scans/scan-1');

    expect(
      await screen.findByText(/Trivy exceeded maximum container execution time\./i)
    ).toBeInTheDocument();
    expect(screen.getByText('DB_UNAVAILABLE')).toBeInTheDocument();
    expect(screen.getByText(/SKIPPED/i)).toBeInTheDocument();
    expect(screen.getByText(/No findings in this scan/i)).toBeInTheDocument();
  });

  it('handles scan cancellation confirmation and 409 terminal-race errors', async () => {
    const mockFetch = createScanMockFetch({
      scanSequence: [
        makeScan({
          status: ScanLifecycleStatusValue.IN_PROGRESS,
          isActive: true,
          completedAt: null,
        }),
      ],
      onCancelScan: async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'CONFLICT',
              message: 'Scan already reached a terminal state.',
            },
          }),
          { status: 409, headers: { 'Content-Type': 'application/json' } }
        ),
    });
    vi.stubGlobal('fetch', mockFetch);

    renderAuthenticatedApp('/scans/scan-1');

    const cancelBtn = await screen.findByRole('button', { name: /Cancel Scan/i });
    fireEvent.click(cancelBtn);

    const confirmBtn = await screen.findByRole('button', { name: /Confirm Cancel/i });
    fireEvent.click(confirmBtn);

    expect(
      await screen.findByText(
        /Scan reached a terminal state before cancellation could be applied\./i
      )
    ).toBeInTheDocument();
  });

  it('hides Run Scan and Cancel Scan controls for VIEWER role', async () => {
    const mockFetch = createScanMockFetch({
      role: 'VIEWER',
      scanSequence: [
        makeScan({
          status: ScanLifecycleStatusValue.IN_PROGRESS,
          isActive: true,
          completedAt: null,
        }),
      ],
    });
    vi.stubGlobal('fetch', mockFetch);

    renderAuthenticatedApp('/projects/proj-1');
    await screen.findByText('Checkout API');
    expect(screen.queryByRole('button', { name: /Run Scan/i })).not.toBeInTheDocument();

    cleanup();
    renderAuthenticatedApp('/scans/scan-1');
    await screen.findByText(/Scan scan-1/i);
    expect(screen.queryByRole('button', { name: /Cancel Scan/i })).not.toBeInTheDocument();
  });
});
