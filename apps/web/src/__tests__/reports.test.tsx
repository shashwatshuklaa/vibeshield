// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ReportsPage } from '@/pages/ReportsPage';
import { useAuthStore } from '@/stores/auth-store';

function renderReportsPage() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <ReportsPage />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe('ReportsPage UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useAuthStore.setState({
      user: { id: 'u1', email: 'viewer@vibeshield.dev', displayName: 'Viewer' },
      accessToken: 'tok-123',
      isBootstrapping: false,
      selectedOrganizationId: 'org-1',
    });
  });

  it('renders report generator, generates a report, and displays report history for VIEWER', async () => {
    const reports: Array<Record<string, unknown>> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/organizations')) {
        return new Response(
          JSON.stringify({
            organizations: [
              {
                id: 'org-1',
                name: 'Acme Sec',
                slug: 'acme-sec',
                role: 'VIEWER',
                createdBy: 'u1',
                createdAt: '2026-12-01T00:00:00Z',
                updatedAt: '2026-12-01T00:00:00Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/projects?')) {
        return new Response(
          JSON.stringify({
            projects: [],
            pagination: { page: 1, limit: 50, total: 0, totalPages: 0 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/reports/types')) {
        return new Response(
          JSON.stringify({
            reportTypes: [
              {
                type: 'ORGANIZATION_POSTURE',
                label: 'Organization Security Posture',
                description: 'Summary',
                supportedFormats: ['PDF', 'JSON', 'CSV'],
                requiresProject: false,
                requiresScan: false,
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/reports/history')) {
        return new Response(
          JSON.stringify({
            reports,
            pagination: { page: 1, limit: 20, total: reports.length, totalPages: 1 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/reports/generate') && init?.method === 'POST') {
        const rep = {
          id: 'rep-1',
          organizationId: 'org-1',
          projectId: null,
          scanId: null,
          reportType: 'ORGANIZATION_POSTURE',
          format: 'PDF',
          schemaVersion: '1.0.0',
          requestedByUserId: 'u1',
          filters: {
            fromDate: '2026-11-12T00:00:00Z',
            toDate: '2026-12-12T00:00:00Z',
            projectId: null,
            scanId: null,
            branch: null,
            severity: null,
            scanner: null,
          },
          filename: 'vibeshield-organization-posture-2026-12-12.pdf',
          contentType: 'application/pdf',
          sizeBytes: 2048,
          recordCount: 3,
          truncated: false,
          generatedAt: '2026-12-12T10:00:00Z',
        };
        reports.push(rep);
        return new Response(JSON.stringify({ report: rep }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('{}', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    renderReportsPage();

    await waitFor(() => {
      expect(screen.getByText('Security Reporting & Export')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Generate Report' }));

    await waitFor(() => {
      expect(
        screen.getByText(/Generated vibeshield-organization-posture-2026-12-12\.pdf/i)
      ).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Download PDF/i })).toBeInTheDocument();
  });
});
