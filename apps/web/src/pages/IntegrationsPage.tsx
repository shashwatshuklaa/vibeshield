import { GitBranch } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, ErrorState, LoadingState } from '@/components/ui/state-panels';
import { useGitHubInstallationsQuery, useOrganizationsQuery } from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';

export function IntegrationsPage() {
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const orgsQuery = useOrganizationsQuery();
  const activeOrg =
    (orgsQuery.data ?? []).find((o) => o.id === selectedOrganizationId) ??
    orgsQuery.data?.[0] ??
    null;

  const installationsQuery = useGitHubInstallationsQuery(activeOrg?.id ?? null);
  const installations = installationsQuery.data ?? [];

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Integrations</h1>
        <p className="text-xs text-zinc-400">
          GitHub App installations and repository access for{' '}
          {activeOrg?.name ?? 'your organization'}
        </p>
      </div>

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
              description="Connect a GitHub App installation through the API onboarding flow to enable repository scanning."
            />
          ) : (
            <ul className="divide-y divide-zinc-800/70">
              {installations.map((inst) => (
                <li key={inst.id} className="flex items-center justify-between py-3 text-xs">
                  <div className="flex items-center gap-3">
                    <GitBranch className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                    <div>
                      <div className="font-medium text-zinc-100">{inst.accountLogin}</div>
                      <div className="text-[11px] text-zinc-500">
                        {inst.accountType} · Installation #{inst.githubInstallationId} · Synced{' '}
                        {formatDateTime(inst.lastSyncedAt)}
                      </div>
                    </div>
                  </div>
                  <Badge variant={inst.isActive ? 'success' : 'warning'}>{inst.status}</Badge>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card className="border-dashed border-zinc-800 bg-zinc-900/30">
        <CardHeader>
          <CardTitle>Additional SCM & Notification Integrations</CardTitle>
          <CardDescription>Planned module placeholder</CardDescription>
        </CardHeader>
        <CardContent className="text-xs text-zinc-400">
          Self-serve GitHub App installation linking, webhook management, and alert destination
          integrations will be added in an upcoming milestone.
        </CardContent>
      </Card>
    </div>
  );
}
