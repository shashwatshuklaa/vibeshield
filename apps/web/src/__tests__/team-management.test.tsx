// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '@/App';
import { useAuthStore } from '@/stores/auth-store';
import type { OrganizationRole } from '@/types/api';

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

function createTeamMockFetch(role: OrganizationRole = 'OWNER') {
  let members = [
    {
      membershipId: 'mem-1',
      userId: 'u1',
      email: 'owner@vibeshield.dev',
      displayName: 'Alex Owner',
      role,
      status: 'ACTIVE',
      createdAt: '2026-12-01T00:00:00Z',
    },
    {
      membershipId: 'mem-2',
      userId: 'u2',
      email: 'dev@vibeshield.dev',
      displayName: 'Sam Developer',
      role: 'MEMBER',
      status: 'ACTIVE',
      createdAt: '2026-12-02T00:00:00Z',
    },
  ];
  let invitations = [
    {
      id: 'inv-1',
      organizationId: 'org-1',
      email: 'pending@vibeshield.dev',
      role: 'VIEWER',
      status: 'PENDING',
      invitedByUserId: 'u1',
      expiresAt: '2026-12-20T00:00:00Z',
      lastSentAt: '2026-12-10T00:00:00Z',
      acceptedAt: null,
      revokedAt: null,
      createdAt: '2026-12-10T00:00:00Z',
      updatedAt: '2026-12-10T00:00:00Z',
    },
  ];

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

    if (url.includes('/organizations/invitations/inspect') && method === 'POST') {
      const body = JSON.parse(String(init?.body ?? '{}')) as { token?: string };
      if (body.token === 'expired-token-123456') {
        return new Response(
          JSON.stringify({
            invitation: {
              organizationName: 'Acme Security',
              organizationSlug: 'acme-security',
              role: 'MEMBER',
              invitedEmailMasked: 'al***@vibeshield.dev',
              status: 'EXPIRED',
              expiresAt: '2026-12-01T00:00:00Z',
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          invitation: {
            organizationName: 'Acme Security',
            organizationSlug: 'acme-security',
            role: 'MEMBER',
            invitedEmailMasked: 'al***@vibeshield.dev',
            status: 'PENDING',
            expiresAt: '2026-12-20T00:00:00Z',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/invitations/accept') && method === 'POST') {
      return new Response(
        JSON.stringify({
          membership: { organizationId: 'org-1', membershipId: 'mem-9', role: 'MEMBER' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/members/mem-2') && method === 'PATCH') {
      const body = JSON.parse(String(init?.body ?? '{}')) as { role: OrganizationRole };
      members = members.map((m) => (m.membershipId === 'mem-2' ? { ...m, role: body.role } : m));
      return new Response(JSON.stringify({ member: members[1] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.includes('/organizations/org-1/members') && method === 'GET') {
      return new Response(
        JSON.stringify({
          members,
          pagination: { page: 1, limit: 10, total: members.length, totalPages: 1 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/invitations/inv-1/revoke') && method === 'POST') {
      invitations = [];
      return new Response(
        JSON.stringify({
          invitation: { id: 'inv-1', status: 'REVOKED' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/invitations') && method === 'POST') {
      const body = JSON.parse(String(init?.body ?? '{}')) as {
        email: string;
        role: OrganizationRole;
      };
      const created = {
        id: 'inv-2',
        organizationId: 'org-1',
        email: body.email,
        role: body.role,
        status: 'PENDING',
        invitedByUserId: 'u1',
        expiresAt: '2026-12-20T00:00:00Z',
        lastSentAt: '2026-12-12T00:00:00Z',
        acceptedAt: null,
        revokedAt: null,
        createdAt: '2026-12-12T00:00:00Z',
        updatedAt: '2026-12-12T00:00:00Z',
      };
      invitations = [created, ...invitations];
      return new Response(
        JSON.stringify({
          invitation: created,
          delivery: {
            delivered: false,
            mode: 'not_configured',
            reason: 'Email delivery provider is not configured on this server.',
          },
          oneTimeInviteToken: 'one-time-secret-token-12345',
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/invitations') && method === 'GET') {
      return new Response(
        JSON.stringify({
          invitations,
          pagination: { page: 1, limit: 25, total: invitations.length, totalPages: 1 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.includes('/organizations/org-1/audit-logs')) {
      return new Response(
        JSON.stringify({
          events: [
            {
              id: 'evt-1',
              organizationId: 'org-1',
              actorUserId: 'u1',
              action: 'INVITATION_CREATED',
              targetUserId: null,
              targetInvitationId: 'inv-1',
              previousRole: null,
              newRole: 'VIEWER',
              metadata: {},
              createdAt: '2026-12-10T00:00:00Z',
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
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

    return new Response(JSON.stringify({ message: `Unhandled URL: ${url}` }), { status: 404 });
  });
}

function renderPath(path: string) {
  useAuthStore
    .getState()
    .setSession(
      { id: 'u1', email: 'owner@vibeshield.dev', displayName: 'Alex Owner' },
      'in-memory-token'
    );
  useAuthStore.getState().setSelectedOrganizationId('org-1');

  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe('Organization Team Management & Invitation Acceptance UI (Task 112)', () => {
  beforeEach(() => {
    useAuthStore.getState().clearSession();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('allows OWNER to invite teammates, display one-time invite link, update roles, and revoke invitations', async () => {
    vi.stubGlobal('fetch', createTeamMockFetch('OWNER'));

    renderPath('/settings');

    expect(await screen.findByText('Sam Developer')).toBeInTheDocument();
    expect(screen.getByText('pending@vibeshield.dev')).toBeInTheDocument();
    expect(screen.getByText('INVITATION_CREATED')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Teammate Email/i), {
      target: { value: 'newdev@vibeshield.dev' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Send Invite/i }));

    expect(
      await screen.findByText(/One-Time Invitation Link \(shown once, not persisted\)/i)
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Role for dev@vibeshield.dev'), {
      target: { value: 'ADMIN' },
    });
    expect(await screen.findByText(/Member role updated\./i)).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: /Revoke/i })[0]!);
    expect(await screen.findByText(/Revoked invitation/i)).toBeInTheDocument();
  });

  it('shows read-only view and hides invite/role controls for VIEWER role', async () => {
    vi.stubGlobal('fetch', createTeamMockFetch('VIEWER'));

    renderPath('/settings');

    expect(
      await screen.findByText(/Read-only team view \(VIEWER\): inviting members/i)
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Send Invite/i })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Role for dev@vibeshield.dev')).not.toBeInTheDocument();
  });

  it('inspects and accepts a valid invitation, and blocks expired invitations', async () => {
    vi.stubGlobal('fetch', createTeamMockFetch('VIEWER'));

    renderPath('/invitations/accept?token=expired-token-123456');
    expect(
      await screen.findByText(/This invitation is expired and can no longer be accepted\./i)
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Accept Invitation/i })).not.toBeInTheDocument();

    cleanup();
    renderPath('/invitations/accept?token=valid-token-123456');
    const acceptBtn = await screen.findByRole('button', { name: /Accept Invitation/i });
    fireEvent.click(acceptBtn);

    await waitFor(() => {
      expect(screen.getByText(/Invitation accepted\./i)).toBeInTheDocument();
    });
  });
});
