import * as React from 'react';
import { GitBranch, Plus, RefreshCw } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, ErrorState, LoadingState } from '@/components/ui/state-panels';
import {
  useGitHubInstallationsQuery,
  useOrganizationsQuery,
  useStartGitHubInstallationMutation,
  useSyncInstallationPermissionsMutation,
  useUpgradeInstallationPermissionsMutation,
} from '@/hooks/use-security-queries';
import { cn, formatDateTime } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import { canManageGitHubIntegrations } from '@/types/api';

const GITHUB_OAUTH_CONTEXT_KEY = 'vibeshield_github_oauth_ctx';

export function IntegrationsPage() {
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const orgsQuery = useOrganizationsQuery();
  const activeOrg =
    (orgsQuery.data ?? []).find((o) => o.id === selectedOrganizationId) ??
    orgsQuery.data?.[0] ??
    null;

  const allowManage = canManageGitHubIntegrations(activeOrg?.role);
  const installationsQuery = useGitHubInstallationsQuery(
    allowManage && activeOrg ? activeOrg.id : null
  );
  const startInstallMutation = useStartGitHubInstallationMutation(activeOrg?.id ?? null);
  const upgradePermMutation = useUpgradeInstallationPermissionsMutation(activeOrg?.id ?? null);
  const syncPermMutation = useSyncInstallationPermissionsMutation(activeOrg?.id ?? null);
  const [connectError, setConnectError] = React.useState<string | null>(null);
  const [permNotice, setPermNotice] = React.useState<string | null>(null);

  const installations = installationsQuery.data ?? [];

  const handleConnect = async () => {
    if (!activeOrg) return;
    setConnectError(null);
    try {
      const result = await startInstallMutation.mutateAsync('install');
      try {
        window.sessionStorage.setItem(
          GITHUB_OAUTH_CONTEXT_KEY,
          JSON.stringify({
            organizationId: activeOrg.id,
            returnTo: '/integrations',
          })
        );
      } catch {
        // Ignore storage errors.
      }
      window.location.assign(result.authorizeUrl);
    } catch (err) {
      setConnectError(
        err instanceof Error ? err.message : 'Unable to start GitHub App installation.'
      );
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Integrations</h1>
          <p className="text-xs text-zinc-400">
            GitHub App installations and repository access for{' '}
            {activeOrg?.name ?? 'your organization'}
          </p>
        </div>
        {activeOrg && allowManage ? (
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => void installationsQuery.refetch()}
              disabled={installationsQuery.isFetching}
            >
              <RefreshCw
                className={cn('h-3.5 w-3.5', installationsQuery.isFetching && 'animate-spin')}
                aria-hidden="true"
              />
              Refresh
            </Button>
            <Button
              size="sm"
              onClick={() => void handleConnect()}
              disabled={startInstallMutation.isPending}
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              Connect GitHub App
            </Button>
          </div>
        ) : null}
      </div>

      {connectError ? <ErrorState title="GitHub connection failed" message={connectError} /> : null}
      {permNotice ? (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-950/20 px-3 py-2 text-xs text-emerald-200">
          {permNotice}
        </div>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>GitHub App Installations</CardTitle>
          <CardDescription>
            Connected GitHub accounts authorized for repository acquisition
          </CardDescription>
        </CardHeader>
        <CardContent>
          {!activeOrg ? (
            <EmptyState
              title="No organization selected"
              description="Select an organization to view GitHub integrations."
            />
          ) : !allowManage ? (
            <EmptyState
              title="Admin or Owner role required"
              description={`Your role (${activeOrg.role}) does not have permission to view or manage GitHub App installations.`}
            />
          ) : installationsQuery.isLoading ? (
            <LoadingState label="Loading GitHub installations..." />
          ) : installationsQuery.isError ? (
            <ErrorState
              message={installationsQuery.error.message}
              onRetry={() => void installationsQuery.refetch()}
            />
          ) : installations.length === 0 ? (
            <EmptyState
              title="No GitHub installations connected"
              description="Connect a GitHub App installation to authorize repository discovery and scanning."
              action={
                <Button
                  size="sm"
                  onClick={() => void handleConnect()}
                  disabled={startInstallMutation.isPending}
                >
                  Connect GitHub App
                </Button>
              }
            />
          ) : (
            <ul className="divide-y divide-zinc-800/70">
              {installations.map((inst) => {
                const hasWrite =
                  inst.grantedPermissions?.contents === 'write' &&
                  inst.grantedPermissions?.pull_requests === 'write';
                return (
                  <li
                    key={inst.id}
                    className="flex flex-col gap-3 py-3 text-xs sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex items-center gap-3">
                      <GitBranch className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-zinc-100">{inst.accountLogin}</span>
                          <Badge variant={inst.status === 'ACTIVE' ? 'success' : 'warning'}>
                            {inst.status}
                          </Badge>
                          <Badge variant={hasWrite ? 'info' : 'neutral'}>
                            {hasWrite ? 'REMEDIATION PR ENABLED' : 'READ-ONLY'}
                          </Badge>
                        </div>
                        <div className="text-[11px] text-zinc-500">
                          {inst.accountType} · #{inst.githubInstallationId} ·{' '}
                          {inst.repositorySelection} repositories · Synced{' '}
                          {formatDateTime(inst.lastSyncedAt)}
                        </div>
                      </div>
                    </div>
                    {allowManage && inst.status === 'ACTIVE' ? (
                      <div className="flex flex-wrap items-center gap-2">
                        {!hasWrite ? (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={upgradePermMutation.isPending}
                            onClick={() => {
                              setConnectError(null);
                              setPermNotice(null);
                              void upgradePermMutation
                                .mutateAsync(inst.id)
                                .then((res) => {
                                  window.open(res.upgradeUrl, '_blank', 'noopener,noreferrer');
                                  setPermNotice(
                                    `${res.reason} After updating permissions on GitHub, click Sync Permissions.`
                                  );
                                })
                                .catch((err) => {
                                  setConnectError(
                                    err instanceof Error
                                      ? err.message
                                      : 'Unable to initiate permission upgrade.'
                                  );
                                });
                            }}
                          >
                            Upgrade Write Permissions
                          </Button>
                        ) : null}
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={syncPermMutation.isPending}
                          onClick={() => {
                            setConnectError(null);
                            setPermNotice(null);
                            void syncPermMutation
                              .mutateAsync(inst.id)
                              .then((res) => {
                                setPermNotice(
                                  res.writeSupported
                                    ? 'Permissions synced: Remediation PR write access verified.'
                                    : 'Permissions synced: Installation remains read-only.'
                                );
                              })
                              .catch((err) => {
                                setConnectError(
                                  err instanceof Error
                                    ? err.message
                                    : 'Unable to sync installation permissions.'
                                );
                              });
                          }}
                        >
                          Sync Permissions
                        </Button>
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card className="border-dashed border-zinc-800 bg-zinc-900/30">
        <CardHeader>
          <CardTitle>Webhook & Alert Destinations</CardTitle>
          <CardDescription>Planned module placeholder</CardDescription>
        </CardHeader>
        <CardContent className="text-xs text-zinc-400">
          Webhook delivery inspection and outbound notification channels (Slack/PagerDuty) will be
          added in an upcoming milestone.
        </CardContent>
      </Card>
    </div>
  );
}
