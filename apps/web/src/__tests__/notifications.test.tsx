// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NotificationCenter } from '@/components/notifications/NotificationCenter';
import { NotificationSettingsSection } from '@/components/notifications/NotificationSettingsSection';
import { Severity } from '@vibeshield/types';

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

describe('Notifications & Alerting Frontend UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders NotificationCenter unread badge, opens dropdown, and marks notification read', async () => {
    let isRead = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/notifications/unread-count')) {
        return new Response(JSON.stringify({ unreadCount: isRead ? 0 : 1 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/notifications/notif-1/read') && init?.method === 'POST') {
        isRead = true;
        return new Response(
          JSON.stringify({
            notification: {
              id: 'notif-1',
              organizationId: 'org-1',
              recipientUserId: 'u1',
              eventType: 'CRITICAL_HIGH_FINDINGS',
              category: 'FINDINGS',
              severity: Severity.CRITICAL,
              priority: 'CRITICAL',
              title: 'Critical findings detected',
              message: '1 critical finding detected.',
              projectId: 'proj-1',
              resourceType: 'SCAN',
              resourceId: 'scan-1',
              targetHref: '/scans/scan-1',
              isRead: true,
              readAt: new Date().toISOString(),
              deliveredAt: new Date().toISOString(),
              emailDeliveryStatus: 'SKIPPED',
              createdAt: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/notifications?')) {
        return new Response(
          JSON.stringify({
            notifications: [
              {
                id: 'notif-1',
                organizationId: 'org-1',
                recipientUserId: 'u1',
                eventType: 'CRITICAL_HIGH_FINDINGS',
                category: 'FINDINGS',
                severity: Severity.CRITICAL,
                priority: 'CRITICAL',
                title: 'Critical findings detected',
                message: '1 critical finding detected.',
                projectId: 'proj-1',
                resourceType: 'SCAN',
                resourceId: 'scan-1',
                targetHref: '/scans/scan-1',
                isRead,
                readAt: isRead ? new Date().toISOString() : null,
                deliveredAt: new Date().toISOString(),
                emailDeliveryStatus: 'SKIPPED',
                createdAt: new Date().toISOString(),
                updatedAt: new Date().toISOString(),
              },
            ],
            pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<NotificationCenter organizationId="org-1" />);

    await waitFor(() => {
      expect(screen.getByTestId('notification-unread-badge')).toHaveTextContent('1');
    });

    fireEvent.click(screen.getByRole('button', { name: 'Notifications' }));

    await waitFor(() => {
      expect(screen.getByText('Critical findings detected')).toBeInTheDocument();
    });
    expect(screen.getByText('View details →')).toHaveAttribute('href', '/scans/scan-1');

    fireEvent.click(screen.getByRole('button', { name: /Mark read/i }));
    await waitFor(() => {
      expect(screen.queryByTestId('notification-unread-badge')).not.toBeInTheDocument();
    });
  });

  it('hides webhook management from VIEWER and displays it for OWNER', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/notifications/preferences')) {
        return new Response(
          JSON.stringify({
            preferences: {
              organizationId: 'org-1',
              userId: 'u1',
              enabledCategories: {
                SCANS: true,
                FINDINGS: true,
                POLICIES: true,
                REMEDIATION: true,
                INTEGRATIONS: true,
              },
              minimumSeverity: Severity.LOW,
              inAppEnabled: true,
              emailEnabled: false,
              webhookRoutingEnabled: true,
              updatedAt: null,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/notifications/webhooks/deliveries')) {
        return new Response(JSON.stringify({ deliveries: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/notifications/webhooks')) {
        return new Response(JSON.stringify({ webhooks: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('{}', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const { rerender } = renderWithProviders(
      <NotificationSettingsSection organizationId="org-1" actorRole="VIEWER" />
    );

    await waitFor(() => {
      expect(screen.getByText('Notification Preferences')).toBeInTheDocument();
    });
    expect(screen.queryByText('Organization Alert Webhooks')).not.toBeInTheDocument();

    rerender(
      <QueryClientProvider
        client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
      >
        <MemoryRouter>
          <NotificationSettingsSection organizationId="org-1" actorRole="OWNER" />
        </MemoryRouter>
      </QueryClientProvider>
    );

    await waitFor(() => {
      expect(screen.getByText('Organization Alert Webhooks')).toBeInTheDocument();
    });
  });
});
