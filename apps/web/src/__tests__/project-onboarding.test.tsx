// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '@/App';
import { useAuthStore } from '@/stores/auth-store';

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

function renderOnboardingApp(initialEntries: string[] = ['/projects/new']) {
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

describe('@vibeshield/web Project Management & GitHub Onboarding', () => {
  beforeEach(() => {
    useAuthStore.getState().clearSession();
    useAuthStore
      .getState()
      .setSession(
        { id: 'u1', email: 'owner@vibeshield.dev', displayName: 'Owner User' },
        'in-memory-token'
      );
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('creates a project, connects an installation repository, and lands on ProjectDetailPage', async () => {
    let projectCreateCalls = 0;
    let connectRepoCalls = 0;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input.toString();

        if (url.endsWith('/organizations')) {
          return new Response(
            JSON.stringify({
              organizations: [
                {
                  id: 'org-1',
                  name: 'Acme Security',
                  slug: 'acme-security',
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

        if (url.endsWith('/organizations/org-1/github/installations')) {
          return new Response(
            JSON.stringify({
              installations: [
                {
                  id: 'inst-rec-1',
                  organizationId: 'org-1',
                  githubInstallationId: 9001,
                  githubAppId: 123,
                  accountId: 456,
                  accountLogin: 'acme-org',
                  accountType: 'Organization',
                  repositorySelection: 'selected',
                  status: 'ACTIVE',
                  suspendedAt: null,
                  revokedAt: null,
                  lastSyncedAt: '2026-12-10T00:00:00Z',
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.includes('/organizations/org-1/github/repositories')) {
          return new Response(
            JSON.stringify({
              installationId: 'inst-rec-1',
              githubInstallationId: 9001,
              repositories: [
                {
                  githubRepositoryId: 777,
                  name: 'billing-api',
                  fullName: 'acme-org/billing-api',
                  ownerLogin: 'acme-org',
                  defaultBranch: 'main',
                  isPrivate: true,
                  isArchived: false,
                  htmlUrl: 'https://github.com/acme-org/billing-api',
                },
                {
                  githubRepositoryId: 888,
                  name: 'docs-site',
                  fullName: 'acme-org/docs-site',
                  ownerLogin: 'acme-org',
                  defaultBranch: 'trunk',
                  isPrivate: false,
                  isArchived: false,
                  htmlUrl: 'https://github.com/acme-org/docs-site',
                },
              ],
              pagination: { page: 1, perPage: 20, total: 2, totalPages: 1, hasNextPage: false },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.endsWith('/organizations/org-1/projects') && init?.method === 'POST') {
          projectCreateCalls += 1;
          return new Response(
            JSON.stringify({
              project: {
                id: 'proj-new-1',
                organizationId: 'org-1',
                name: 'Billing API',
                slug: 'billing-api',
                description: 'Payment service',
                createdBy: 'u1',
                archivedAt: null,
                createdAt: '2026-12-11T00:00:00Z',
                updatedAt: '2026-12-11T00:00:00Z',
              },
            }),
            { status: 201, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (
          url.endsWith('/organizations/org-1/projects/proj-new-1/github') &&
          init?.method === 'POST'
        ) {
          connectRepoCalls += 1;
          return new Response(
            JSON.stringify({
              connection: {
                id: 'conn-1',
                projectId: 'proj-new-1',
                organizationId: 'org-1',
                ownerLogin: 'acme-org',
                repoName: 'billing-api',
                fullName: 'acme-org/billing-api',
                defaultBranch: 'main',
                isPrivate: true,
                repositoryAccessState: 'CONNECTED',
                installationAvailability: 'ACTIVE',
                lastSyncedAt: '2026-12-11T00:00:00Z',
              },
            }),
            { status: 201, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.endsWith('/organizations/org-1/projects/proj-new-1/github')) {
          return new Response(
            JSON.stringify({
              connection: {
                id: 'conn-1',
                projectId: 'proj-new-1',
                organizationId: 'org-1',
                ownerLogin: 'acme-org',
                repoName: 'billing-api',
                fullName: 'acme-org/billing-api',
                defaultBranch: 'main',
                isPrivate: true,
                repositoryAccessState: 'CONNECTED',
                installationAvailability: 'ACTIVE',
                lastSyncedAt: '2026-12-11T00:00:00Z',
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.endsWith('/organizations/org-1/projects/proj-new-1')) {
          return new Response(
            JSON.stringify({
              project: {
                id: 'proj-new-1',
                organizationId: 'org-1',
                name: 'Billing API',
                slug: 'billing-api',
                description: 'Payment service',
                createdBy: 'u1',
                archivedAt: null,
                createdAt: '2026-12-11T00:00:00Z',
                updatedAt: '2026-12-11T00:00:00Z',
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.includes('/scans') || url.includes('/findings')) {
          return new Response(JSON.stringify({ scans: [], findings: [], total: 0 }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }

        if (url.includes('/organizations/org-1/projects')) {
          return new Response(
            JSON.stringify({
              projects: [],
              pagination: { page: 1, limit: 50, total: 0, totalPages: 0 },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        return new Response(JSON.stringify({ scans: [], findings: [], total: 0 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );

    renderOnboardingApp(['/projects/new']);

    expect(await screen.findByText('acme-org/billing-api')).toBeInTheDocument();

    // Search repositories
    fireEvent.change(screen.getByLabelText('Search repositories'), {
      target: { value: 'billing' },
    });
    expect(screen.queryByText('acme-org/docs-site')).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Project Name'), { target: { value: 'Billing API' } });
    fireEvent.change(screen.getByLabelText('Description (optional)'), {
      target: { value: 'Payment service' },
    });

    // Validation requires selecting a repository before creating
    fireEvent.click(screen.getByRole('button', { name: 'Create Project' }));
    expect(await screen.findByText('Select a GitHub repository to onboard.')).toBeInTheDocument();
    expect(projectCreateCalls).toBe(0);

    // Select repository and submit
    fireEvent.click(screen.getByRole('option', { name: /acme-org\/billing-api/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Create Project' }));

    await waitFor(() => {
      expect(screen.getByText('Connected Repository')).toBeInTheDocument();
    });
    expect(screen.getByText('acme-org/billing-api')).toBeInTheDocument();
    expect(projectCreateCalls).toBe(1);
    expect(connectRepoCalls).toBe(1);
  });

  it('preserves state and retries repository connection without creating duplicate project', async () => {
    let projectCreateCalls = 0;
    let connectRepoAttempts = 0;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input.toString();

        if (url.endsWith('/organizations')) {
          return new Response(
            JSON.stringify({
              organizations: [
                {
                  id: 'org-1',
                  name: 'Acme Security',
                  slug: 'acme-security',
                  role: 'ADMIN',
                  createdBy: 'u1',
                  createdAt: '2026-12-01T00:00:00Z',
                  updatedAt: '2026-12-01T00:00:00Z',
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.endsWith('/organizations/org-1/github/installations')) {
          return new Response(
            JSON.stringify({
              installations: [
                {
                  id: 'inst-rec-1',
                  organizationId: 'org-1',
                  githubInstallationId: 9001,
                  githubAppId: 123,
                  accountId: 456,
                  accountLogin: 'acme-org',
                  accountType: 'Organization',
                  repositorySelection: 'all',
                  status: 'ACTIVE',
                  suspendedAt: null,
                  revokedAt: null,
                  lastSyncedAt: '2026-12-10T00:00:00Z',
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.includes('/organizations/org-1/github/repositories')) {
          return new Response(
            JSON.stringify({
              installationId: 'inst-rec-1',
              githubInstallationId: 9001,
              repositories: [
                {
                  githubRepositoryId: 777,
                  name: 'billing-api',
                  fullName: 'acme-org/billing-api',
                  ownerLogin: 'acme-org',
                  defaultBranch: 'main',
                  isPrivate: true,
                  isArchived: false,
                  htmlUrl: 'https://github.com/acme-org/billing-api',
                },
              ],
              pagination: { page: 1, perPage: 20, total: 1, totalPages: 1, hasNextPage: false },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.endsWith('/organizations/org-1/projects') && init?.method === 'POST') {
          projectCreateCalls += 1;
          return new Response(
            JSON.stringify({
              project: {
                id: 'proj-retry-1',
                organizationId: 'org-1',
                name: 'Retry App',
                slug: 'retry-app',
                description: null,
                createdBy: 'u1',
                archivedAt: null,
                createdAt: '2026-12-11T00:00:00Z',
                updatedAt: '2026-12-11T00:00:00Z',
              },
            }),
            { status: 201, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (
          url.endsWith('/organizations/org-1/projects/proj-retry-1/github') &&
          init?.method === 'POST'
        ) {
          connectRepoAttempts += 1;
          if (connectRepoAttempts === 1) {
            return new Response(
              JSON.stringify({
                error: { code: 'GITHUB_UNAVAILABLE', message: 'Temporary GitHub API outage' },
              }),
              { status: 503, headers: { 'Content-Type': 'application/json' } }
            );
          }
          return new Response(
            JSON.stringify({
              connection: {
                id: 'conn-1',
                projectId: 'proj-retry-1',
                organizationId: 'org-1',
                ownerLogin: 'acme-org',
                repoName: 'billing-api',
                fullName: 'acme-org/billing-api',
                defaultBranch: 'main',
                isPrivate: true,
                repositoryAccessState: 'CONNECTED',
                installationAvailability: 'ACTIVE',
                lastSyncedAt: '2026-12-11T00:00:00Z',
              },
            }),
            { status: 201, headers: { 'Content-Type': 'application/json' } }
          );
        }

        if (url.endsWith('/organizations/org-1/projects/proj-retry-1')) {
          return new Response(
            JSON.stringify({
              project: {
                id: 'proj-retry-1',
                organizationId: 'org-1',
                name: 'Retry App',
                slug: 'retry-app',
                description: null,
                createdBy: 'u1',
                archivedAt: null,
                createdAt: '2026-12-11T00:00:00Z',
                updatedAt: '2026-12-11T00:00:00Z',
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        return new Response(
          JSON.stringify({ projects: [], scans: [], findings: [], total: 0, connection: null }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      })
    );

    renderOnboardingApp(['/projects/new']);
    await screen.findByText('acme-org/billing-api');

    fireEvent.change(screen.getByLabelText('Project Name'), { target: { value: 'Retry App' } });
    fireEvent.click(screen.getByRole('option', { name: /acme-org\/billing-api/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Create Project' }));

    expect(
      await screen.findByText('Project created, but repository connection failed')
    ).toBeInTheDocument();
    expect(projectCreateCalls).toBe(1);

    fireEvent.click(screen.getByRole('button', { name: 'Retry Repository Connection' }));
    await waitFor(() => {
      expect(screen.getByText('Connected Repository')).toBeInTheDocument();
    });
    expect(projectCreateCalls).toBe(1);
    expect(connectRepoAttempts).toBe(2);
  });

  it('enforces RBAC for VIEWER on /projects/new and handles GitHub callback states', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.endsWith('/organizations')) {
          return new Response(
            JSON.stringify({
              organizations: [
                {
                  id: 'org-1',
                  name: 'Acme Security',
                  slug: 'acme-security',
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
        if (url.endsWith('/organizations/org-1/github/installations/complete')) {
          return new Response(
            JSON.stringify({
              status: 'APPROVAL_REQUESTED',
              installation: null,
              message: 'Awaiting GitHub org owner approval.',
            }),
            { status: 202, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ projects: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );

    renderOnboardingApp(['/projects/new']);
    expect(await screen.findByText('Permission required')).toBeInTheDocument();
    cleanup();

    renderOnboardingApp([
      '/integrations/github/callback?state=state-token-0123456789&setup_action=request',
    ]);
    expect(await screen.findByText('Approval Pending')).toBeInTheDocument();
    expect(screen.getByText('Awaiting GitHub org owner approval.')).toBeInTheDocument();
  });
});
