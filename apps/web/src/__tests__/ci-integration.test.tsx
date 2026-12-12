// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ProjectCiIntegrationSection } from '@/components/ci/ProjectCiIntegrationSection';

function renderWithProviders(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe('ProjectCiIntegrationSection UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders GitHub Actions YAML setup, recent CI scans, and role-gated token controls', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/ci/tokens')) {
        return new Response(JSON.stringify({ tokens: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/ci/scans')) {
        return new Response(
          JSON.stringify({
            scans: [
              {
                id: 'ci-1',
                organizationId: 'org-1',
                projectId: 'proj-1',
                scanId: 'scan-1',
                provider: 'GITHUB_ACTIONS',
                commitSha: 'a'.repeat(40),
                branch: 'feature/ci',
                pullRequestNumber: 42,
                workflowRunId: '999',
                prFeedbackStatus: 'POSTED_CHECK',
                githubCheckRunId: 777,
                githubCommentId: null,
                gateResult: {
                  scanId: 'scan-1',
                  organizationId: 'org-1',
                  projectId: 'proj-1',
                  scanStatus: 'COMPLETED',
                  outcome: 'BLOCKED',
                  allowedToProceed: false,
                  enforcementMode: 'ENFORCED',
                  policyVersion: 1,
                  blockingSeverity: 'CRITICAL',
                  reasonCodes: ['BLOCKING_SEVERITY_EXCEEDED'],
                  reasons: [
                    {
                      code: 'BLOCKING_SEVERITY_EXCEEDED',
                      message: 'Detected 1 CRITICAL finding.',
                    },
                  ],
                  findingSummary: null,
                  evaluatedAt: '2026-12-12T10:00:00.000Z',
                },
                createdAt: '2026-12-12T10:00:00.000Z',
                updatedAt: '2026-12-12T10:00:00.000Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const { rerender } = renderWithProviders(
      <ProjectCiIntegrationSection organizationId="org-1" projectId="proj-1" actorRole="VIEWER" />
    );

    await waitFor(() => {
      expect(screen.getByText('BLOCKED')).toBeInTheDocument();
    });
    expect(screen.queryByRole('button', { name: 'Create Token' })).not.toBeInTheDocument();
    expect(screen.getByText('PR #42')).toBeInTheDocument();

    rerender(
      <QueryClientProvider
        client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
      >
        <MemoryRouter>
          <ProjectCiIntegrationSection
            organizationId="org-1"
            projectId="proj-1"
            actorRole="OWNER"
          />
        </MemoryRouter>
      </QueryClientProvider>
    );

    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Create Token' })).toBeInTheDocument();
    });
  });
});
