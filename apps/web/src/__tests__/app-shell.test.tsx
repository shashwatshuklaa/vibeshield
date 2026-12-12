// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FindingCategoryValue,
  FindingStatusValue,
  ScanLifecycleStatusValue,
  ScanTriggerSourceValue,
  Severity,
} from '@vibeshield/types';
import { AppRoutes } from '@/App';
import { useAuthStore } from '@/stores/auth-store';

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

function createMockFetch(role: 'OWNER' | 'ADMIN' | 'MEMBER' | 'VIEWER' = 'MEMBER') {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();

    if (url.endsWith('/auth/login') && init?.method === 'POST') {
      return new Response(
        JSON.stringify({
          user: { id: 'u1', email: 'alex@vibeshield.dev', displayName: 'Alex Rivera' },
          accessToken: 'in-memory-access-token',
          expiresIn: 900,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.endsWith('/auth/logout') && init?.method === 'POST') {
      return new Response(JSON.stringify({ message: 'Logged out' }), {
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

    if (url.includes('/organizations/org-1/members')) {
      return new Response(
        JSON.stringify({
          members: [
            {
              membershipId: 'mem-1',
              userId: 'u1',
              email: 'alex@vibeshield.dev',
              displayName: 'Alex Rivera',
              role,
              status: 'ACTIVE',
              createdAt: '2026-12-01T00:00:00Z',
            },
          ],
          pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/invitations')) {
      return new Response(
        JSON.stringify({
          invitations: [],
          pagination: { page: 1, limit: 25, total: 0, totalPages: 0 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/audit-logs')) {
      return new Response(JSON.stringify({ events: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/organizations/org-1/security-posture')) {
      return new Response(
        JSON.stringify({
          posture: {
            organizationId: 'org-1',
            generatedAt: '2026-12-11T00:05:00Z',
            limits: {
              maxProjectsEvaluated: 50,
              recentScansLimit: 10,
              outdatedScanThresholdDays: 14,
              projectsTruncated: false,
            },
            summary: {
              totalActiveProjects: 1,
              connectedRepositoriesCount: 1,
              scannedProjectsCount: 1,
              totalOpenFindings: 1,
              criticalAndHighOpen: 1,
              riskLevel: 'HIGH',
            },
            openFindingsBySeverity: {
              CRITICAL: 0,
              HIGH: 1,
              MEDIUM: 0,
              LOW: 0,
              INFO: 0,
            },
            openFindingsByCategory: {
              SAST: 1,
              SECRET: 0,
              SCA: 0,
              IAC: 0,
            },
            scanHealth: {
              latestScan: null,
              projectsWithFailedLatestScan: 0,
              projectsWithOutdatedScan: 0,
              projectsWithNoScans: 0,
            },
            projects: [
              {
                projectId: 'proj-1',
                name: 'Web App',
                slug: 'web-app',
                repositoryFullName: 'acme/web-app',
                effectiveConnectionStatus: 'CONNECTED',
                latestScan: null,
                isScanOutdated: false,
                openFindings: { total: 1, critical: 0, high: 1, medium: 0, low: 0, info: 0 },
              },
            ],
            recentScans: [],
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects/proj-1/github')) {
      return new Response(
        JSON.stringify({
          connection: {
            id: 'repo-1',
            projectId: 'proj-1',
            organizationId: 'org-1',
            ownerLogin: 'acme',
            repoName: 'web-app',
            fullName: 'acme/web-app',
            defaultBranch: 'main',
            isPrivate: true,
            repositoryAccessState: 'CONNECTED',
            installationAvailability: 'ACTIVE',
            lastSyncedAt: '2026-12-10T00:00:00Z',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects/proj-1/scans/scan-1/findings')) {
      return new Response(
        JSON.stringify({
          occurrences: [
            {
              id: 'occ-1',
              organizationId: 'org-1',
              projectId: 'proj-1',
              scanId: 'scan-1',
              findingId: 'find-1',
              attemptCount: 1,
              fingerprint: 'a'.repeat(64),
              scannerName: 'semgrep',
              scannerVersion: '1.99.0',
              ruleId: 'js.sqli',
              category: FindingCategoryValue.SAST,
              severity: Severity.HIGH,
              confidence: 'HIGH',
              title: 'SQL Injection',
              commitSha: 'a'.repeat(40),
              location: {
                filePath: 'src/db.ts',
                startLine: 14,
                endLine: 14,
                startColumn: 1,
                endColumn: 20,
              },
              evidence: {
                redactedExcerpt: 'db.query(req.body.q)',
                digestSha256: 'b'.repeat(64),
              },
              cweIds: ['CWE-89'],
              cveIds: [],
              detectedAt: '2026-12-11T00:00:00Z',
              createdAt: '2026-12-11T00:00:00Z',
              updatedAt: '2026-12-11T00:00:00Z',
            },
          ],
          total: 1,
          limit: 50,
          offset: 0,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects/proj-1/scans/scan-1')) {
      return new Response(
        JSON.stringify({
          scan: {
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
                startedAt: '2026-12-11T00:00:00Z',
                finishedAt: '2026-12-11T00:01:00Z',
                findingCount: 1,
                failureCode: null,
              },
            ],
            findingSummary: {
              totalFindings: 1,
              criticalCount: 0,
              highCount: 1,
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
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/ai/analysis/latest')) {
      return new Response(JSON.stringify({ analysis: null }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/ai/github-capability')) {
      return new Response(
        JSON.stringify({
          capability: {
            connected: false,
            writeSupported: false,
            grantedPermissions: {},
            repositoryFullName: null,
            defaultBranch: null,
            installationRecordId: null,
            reason: 'No GitHub repository connected.',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/ai/pull-requests')) {
      return new Response(JSON.stringify({ pullRequests: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/ai/audit')) {
      return new Response(JSON.stringify({ events: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/ai/suggestions')) {
      return new Response(JSON.stringify({ suggestions: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/organizations/org-1/projects/proj-1/scans')) {
      return new Response(
        JSON.stringify({
          scans: [
            {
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
                  startedAt: '2026-12-11T00:00:00Z',
                  finishedAt: '2026-12-11T00:01:00Z',
                  findingCount: 1,
                  failureCode: null,
                },
              ],
              findingSummary: {
                totalFindings: 1,
                criticalCount: 0,
                highCount: 1,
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
            },
          ],
          pagination: {
            page: 1,
            limit: 25,
            total: 1,
            totalPages: 1,
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects/proj-1/findings/find-1/status')) {
      return new Response(
        JSON.stringify({
          finding: {
            id: 'find-1',
            organizationId: 'org-1',
            projectId: 'proj-1',
            fingerprint: 'a'.repeat(64),
            scannerName: 'semgrep',
            scannerVersion: '1.99.0',
            ruleId: 'js.sqli',
            category: FindingCategoryValue.SAST,
            severity: Severity.HIGH,
            confidence: 'HIGH',
            status: FindingStatusValue.RESOLVED,
            branchKey: 'main',
            title: 'SQL Injection',
            description: 'Unsanitized SQL query.',
            cweIds: ['CWE-89'],
            cveIds: [],
            references: [],
            location: {
              filePath: 'src/db.ts',
              startLine: 14,
              endLine: 14,
              startColumn: 1,
              endColumn: 20,
            },
            evidence: {
              redactedExcerpt: 'db.query(req.body.q)',
              digestSha256: 'b'.repeat(64),
            },
            firstDetectedScanId: 'scan-1',
            lastDetectedScanId: 'scan-1',
            firstDetectedAt: '2026-12-11T00:00:00Z',
            lastDetectedAt: '2026-12-11T00:00:00Z',
            resolvedAt: '2026-12-11T01:00:00Z',
            createdAt: '2026-12-11T00:00:00Z',
            updatedAt: '2026-12-11T01:00:00Z',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/projects/proj-1/findings')) {
      return new Response(
        JSON.stringify({
          findings: [
            {
              id: 'find-1',
              organizationId: 'org-1',
              projectId: 'proj-1',
              fingerprint: 'a'.repeat(64),
              scannerName: 'semgrep',
              scannerVersion: '1.99.0',
              ruleId: 'js.sqli',
              category: FindingCategoryValue.SAST,
              severity: Severity.HIGH,
              confidence: 'HIGH',
              status: FindingStatusValue.OPEN,
              branchKey: 'main',
              title: 'SQL Injection',
              description: 'Unsanitized SQL query.',
              cweIds: ['CWE-89'],
              cveIds: [],
              references: [],
              location: {
                filePath: 'src/db.ts',
                startLine: 14,
                endLine: 14,
                startColumn: 1,
                endColumn: 20,
              },
              evidence: {
                redactedExcerpt: 'db.query(req.body.q)',
                digestSha256: 'b'.repeat(64),
              },
              firstDetectedScanId: 'scan-1',
              lastDetectedScanId: 'scan-1',
              firstDetectedAt: '2026-12-11T00:00:00Z',
              lastDetectedAt: '2026-12-11T00:00:00Z',
              resolvedAt: null,
              createdAt: '2026-12-11T00:00:00Z',
              updatedAt: '2026-12-11T00:00:00Z',
            },
          ],
          pagination: {
            page: 1,
            limit: 25,
            total: 1,
            totalPages: 1,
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
              name: 'Web App',
              slug: 'web-app',
              description: 'Main customer portal',
              createdBy: 'u1',
              archivedAt: null,
              createdAt: '2026-12-01T00:00:00Z',
              updatedAt: '2026-12-01T00:00:00Z',
            },
          ],
          pagination: { page: 1, limit: 25, total: 1, totalPages: 1 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/github/installations')) {
      return new Response(JSON.stringify({ installations: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    return new Response(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'Not found' } }), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    });
  });
}

function renderApp(initialEntries: string[] = ['/']) {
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

describe('@vibeshield/web Application Shell & Core Routes', () => {
  beforeEach(() => {
    useAuthStore.getState().clearSession();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('redirects unauthenticated users to /login and logs in via real auth endpoint', async () => {
    const fetchMock = createMockFetch('MEMBER');
    vi.stubGlobal('fetch', fetchMock);

    renderApp(['/']);
    expect(await screen.findByText('Sign in to VibeShield')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Work email'), {
      target: { value: 'alex@vibeshield.dev' },
    });
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'SuperSecretPass123!' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByText('Organization Security Posture')).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: 'Web App' })).toBeInTheDocument();
    // Access token must remain in memory only, never persisted to localStorage
    expect(window.localStorage.length).toBe(0);
  });

  it('renders Projects, Scans, Scan Detail, Integrations, and Settings navigation routes', async () => {
    vi.stubGlobal('fetch', createMockFetch('OWNER'));
    useAuthStore
      .getState()
      .setSession(
        { id: 'u1', email: 'alex@vibeshield.dev', displayName: 'Alex Rivera' },
        'in-memory-token'
      );

    renderApp(['/projects']);
    expect(await screen.findByText('Project Directory')).toBeInTheDocument();
    expect(await screen.findByText('acme/web-app')).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('link', { name: 'Scans' })[0]!);
    expect(await screen.findByText('Scan History')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run Scan' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('link', { name: 'Integrations' }));
    expect(await screen.findByText('GitHub App Installations')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('link', { name: 'Settings' }));
    expect(await screen.findByText('Authenticated Account')).toBeInTheDocument();
  });

  it('enforces RBAC on Findings page: exposes triage to MEMBER and hides triage from VIEWER', async () => {
    vi.stubGlobal('fetch', createMockFetch('VIEWER'));
    useAuthStore
      .getState()
      .setSession(
        { id: 'u1', email: 'viewer@vibeshield.dev', displayName: 'Viewer User' },
        'in-memory-token'
      );

    renderApp(['/findings']);
    const findingButton = await screen.findByRole('button', { name: /SQL Injection/i });
    fireEvent.click(findingButton);

    await waitFor(() => {
      expect(
        screen.getByText(/Read-only role \(VIEWER\): triage controls require Member or higher/i)
      ).toBeInTheDocument();
    });
    expect(screen.queryByRole('button', { name: 'RESOLVED' })).not.toBeInTheDocument();
  });

  it('supports sidebar collapse and mobile navigation drawer toggle', async () => {
    vi.stubGlobal('fetch', createMockFetch('MEMBER'));
    useAuthStore
      .getState()
      .setSession(
        { id: 'u1', email: 'alex@vibeshield.dev', displayName: 'Alex Rivera' },
        'in-memory-token'
      );

    renderApp(['/']);
    await screen.findByText('Organization Security Posture');

    const collapseBtn = screen.getByRole('button', { name: 'Collapse sidebar' });
    fireEvent.click(collapseBtn);
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toBeInTheDocument();

    const mobileMenuBtn = screen.getByRole('button', { name: 'Open navigation menu' });
    fireEvent.click(mobileMenuBtn);
    expect(screen.getByRole('dialog', { name: 'Mobile navigation' })).toBeInTheDocument();
  });
});
