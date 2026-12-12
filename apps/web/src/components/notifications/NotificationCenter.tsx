import * as React from 'react';
import { Bell, Check, CheckCheck } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Select } from '@/components/ui/select';
import {
  useMarkAllNotificationsReadMutation,
  useMarkNotificationReadMutation,
  useNotificationsQuery,
  useUnreadNotificationCountQuery,
} from '@/hooks/use-security-queries';
import type { NotificationEventType } from '@/types/api';
import { Severity } from '@vibeshield/types';

function formatRelativeTime(iso: string): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  const min = Math.floor(diffMs / 60_000);
  if (min < 1) return 'just now';
  if (min < 60) return `${min}m ago`;
  const hrs = Math.floor(min / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

function severityBadgeVariant(severity: Severity): 'danger' | 'warning' | 'info' | 'neutral' {
  if (severity === Severity.CRITICAL || severity === Severity.HIGH) return 'danger';
  if (severity === Severity.MEDIUM) return 'warning';
  if (severity === Severity.LOW) return 'info';
  return 'neutral';
}

interface NotificationCenterProps {
  organizationId: string | null;
}

export function NotificationCenter({ organizationId }: NotificationCenterProps) {
  const [open, setOpen] = React.useState(false);
  const [page, setPage] = React.useState(1);
  const [severityFilter, setSeverityFilter] = React.useState<Severity | ''>('');
  const [eventFilter, setEventFilter] = React.useState<NotificationEventType | ''>('');

  const unreadQuery = useUnreadNotificationCountQuery(organizationId);
  const listQuery = useNotificationsQuery(open ? organizationId : null, {
    page,
    limit: 10,
    ...(severityFilter ? { severity: severityFilter } : {}),
    ...(eventFilter ? { eventType: eventFilter } : {}),
  });

  const markReadMutation = useMarkNotificationReadMutation(organizationId);
  const markAllMutation = useMarkAllNotificationsReadMutation(organizationId);

  React.useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open]);

  if (!organizationId) return null;

  const unreadCount = typeof unreadQuery.data === 'number' ? unreadQuery.data : 0;
  const notifications = Array.isArray(listQuery.data?.notifications)
    ? listQuery.data.notifications
    : [];
  const pagination = listQuery.data?.pagination;

  return (
    <div className="relative">
      <Button
        variant="ghost"
        size="icon"
        aria-label="Notifications"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        className="relative h-8 w-8 text-zinc-300"
      >
        <Bell className="h-4 w-4" aria-hidden="true" />
        {unreadCount > 0 ? (
          <span
            data-testid="notification-unread-badge"
            className="absolute -right-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-semibold text-white"
          >
            {unreadCount > 99 ? '99+' : unreadCount}
          </span>
        ) : null}
      </Button>

      {open ? (
        <div
          role="dialog"
          aria-label="Security Notifications"
          className="absolute right-0 top-10 z-50 w-96 max-w-[calc(100vw-2rem)] rounded-lg border border-zinc-800 bg-zinc-950 p-3 shadow-xl"
        >
          <div className="mb-2 flex items-center justify-between gap-2 border-b border-zinc-800 pb-2">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-zinc-100">Notifications</span>
              {unreadCount > 0 ? <Badge variant="danger">{unreadCount} unread</Badge> : null}
            </div>
            <Button
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs"
              disabled={unreadCount === 0 || markAllMutation.isPending}
              onClick={() => void markAllMutation.mutateAsync()}
            >
              <CheckCheck className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
              Mark all read
            </Button>
          </div>

          <div className="mb-2 grid grid-cols-2 gap-2">
            <Select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value as Severity | '');
                setPage(1);
              }}
              className="h-7 text-xs"
            >
              <option value="">All severities</option>
              <option value={Severity.CRITICAL}>Critical</option>
              <option value={Severity.HIGH}>High</option>
              <option value={Severity.MEDIUM}>Medium</option>
              <option value={Severity.LOW}>Low</option>
              <option value={Severity.INFO}>Info</option>
            </Select>
            <Select
              aria-label="Filter by event type"
              value={eventFilter}
              onChange={(e) => {
                setEventFilter(e.target.value as NotificationEventType | '');
                setPage(1);
              }}
              className="h-7 text-xs"
            >
              <option value="">All events</option>
              <option value="SCAN_COMPLETED">Scan completed</option>
              <option value="SCAN_FAILED">Scan failed</option>
              <option value="CRITICAL_HIGH_FINDINGS">Critical/High findings</option>
              <option value="NEW_SECRETS_DETECTED">Secrets detected</option>
              <option value="POLICY_VIOLATION">Policy violation</option>
              <option value="REMEDIATION_PR_CREATED">Remediation PR created</option>
              <option value="GITHUB_INTEGRATION_DISCONNECTED">GitHub disconnected</option>
            </Select>
          </div>

          {listQuery.isLoading ? (
            <p className="py-6 text-center text-xs text-zinc-400">Loading notifications...</p>
          ) : notifications.length === 0 ? (
            <p className="py-6 text-center text-xs text-zinc-400">
              No security notifications match the current filters.
            </p>
          ) : (
            <ul className="max-h-80 space-y-2 overflow-y-auto pr-1">
              {notifications.map((n) => (
                <li
                  key={n.id}
                  className={`rounded-md border p-2.5 text-xs ${
                    n.isRead
                      ? 'border-zinc-800/80 bg-zinc-900/30 text-zinc-400'
                      : 'border-zinc-700 bg-zinc-900/80 text-zinc-100'
                  }`}
                >
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <Badge variant={severityBadgeVariant(n.severity)}>{n.severity}</Badge>
                      <span className="font-mono text-[10px] text-zinc-400">{n.eventType}</span>
                    </div>
                    <span className="text-[10px] text-zinc-500">
                      {formatRelativeTime(n.createdAt)}
                    </span>
                  </div>
                  <p className="font-medium">{n.title}</p>
                  <p className="mt-0.5 text-zinc-400">{n.message}</p>
                  <div className="mt-2 flex items-center justify-between gap-2">
                    {n.targetHref ? (
                      <Link
                        to={n.targetHref}
                        onClick={() => setOpen(false)}
                        className="text-[11px] font-medium text-emerald-400 hover:underline"
                      >
                        View details →
                      </Link>
                    ) : (
                      <span />
                    )}
                    {!n.isRead ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-6 px-2 text-[11px]"
                        disabled={markReadMutation.isPending}
                        onClick={() => void markReadMutation.mutateAsync(n.id)}
                      >
                        <Check className="mr-1 h-3 w-3" aria-hidden="true" />
                        Mark read
                      </Button>
                    ) : null}
                  </div>
                </li>
              ))}
            </ul>
          )}

          {pagination && pagination.totalPages > 1 ? (
            <div className="mt-2 flex items-center justify-between border-t border-zinc-800 pt-2 text-[11px] text-zinc-400">
              <span>
                Page {pagination.page} of {pagination.totalPages}
              </span>
              <div className="flex gap-1">
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-6 px-2 text-xs"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  Prev
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-6 px-2 text-xs"
                  disabled={page >= pagination.totalPages}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                </Button>
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
