import * as React from 'react';
import { BellRing, Webhook } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { EmptyState, ErrorState, LoadingState } from '@/components/ui/state-panels';
import {
  useCreateNotificationWebhookMutation,
  useNotificationPreferencesQuery,
  useNotificationWebhookDeliveriesQuery,
  useNotificationWebhooksQuery,
  useUpdateNotificationPreferencesMutation,
  useUpdateNotificationWebhookMutation,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import {
  canManagePolicies,
  type NotificationCategory,
  type NotificationEventType,
  type NotificationPreferenceView,
  type OrganizationRole,
} from '@/types/api';
import { Severity } from '@vibeshield/types';

const CATEGORY_LABELS: Record<NotificationCategory, string> = {
  SCANS: 'Scan completions & failures',
  FINDINGS: 'Critical/High findings & secrets',
  POLICIES: 'Policy violations & skipped schedules',
  REMEDIATION: 'AI suggestions & remediation PRs',
  INTEGRATIONS: 'GitHub integration health',
};

const WEBHOOK_EVENT_OPTIONS: NotificationEventType[] = [
  'SCAN_COMPLETED',
  'SCAN_FAILED',
  'CRITICAL_HIGH_FINDINGS',
  'NEW_SECRETS_DETECTED',
  'POLICY_VIOLATION',
  'SCHEDULED_SCAN_SKIPPED',
  'SCHEDULED_SCAN_FAILED',
  'REMEDIATION_SUGGESTION_CREATED',
  'REMEDIATION_PR_CREATED',
  'REMEDIATION_PR_FAILED',
  'GITHUB_INTEGRATION_DISCONNECTED',
];

interface NotificationSettingsSectionProps {
  organizationId: string;
  actorRole: OrganizationRole;
}

export function NotificationSettingsSection({
  organizationId,
  actorRole,
}: NotificationSettingsSectionProps) {
  const allowWebhooks = canManagePolicies(actorRole);
  const prefsQuery = useNotificationPreferencesQuery(organizationId);
  const updatePrefsMutation = useUpdateNotificationPreferencesMutation(organizationId);

  const webhooksQuery = useNotificationWebhooksQuery(organizationId, allowWebhooks);
  const deliveriesQuery = useNotificationWebhookDeliveriesQuery(organizationId, allowWebhooks);
  const createWebhookMutation = useCreateNotificationWebhookMutation(organizationId);
  const updateWebhookMutation = useUpdateNotificationWebhookMutation(organizationId);

  const [prefsDraft, setPrefsDraft] = React.useState<NotificationPreferenceView | null>(null);
  const [prefsMsg, setPrefsMsg] = React.useState<string | null>(null);
  const [prefsErr, setPrefsErr] = React.useState<string | null>(null);

  const [whName, setWhName] = React.useState('');
  const [whUrl, setWhUrl] = React.useState('');
  const [whMinSeverity, setWhMinSeverity] = React.useState<Severity>(Severity.LOW);
  const [whErr, setWhErr] = React.useState<string | null>(null);
  const [oneTimeSecret, setOneTimeSecret] = React.useState<string | null>(null);

  React.useEffect(() => {
    const p = prefsQuery.data;
    if (p && p.enabledCategories) {
      setPrefsDraft(structuredClone(p));
    }
  }, [prefsQuery.data]);

  const handleSavePreferences = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!prefsDraft) return;
    setPrefsMsg(null);
    setPrefsErr(null);
    try {
      await updatePrefsMutation.mutateAsync({
        enabledCategories: prefsDraft.enabledCategories,
        minimumSeverity: prefsDraft.minimumSeverity,
        inAppEnabled: prefsDraft.inAppEnabled,
        emailEnabled: prefsDraft.emailEnabled,
        webhookRoutingEnabled: prefsDraft.webhookRoutingEnabled,
      });
      setPrefsMsg('Notification preferences updated.');
    } catch (err) {
      setPrefsErr(err instanceof Error ? err.message : 'Failed to save preferences.');
    }
  };

  const handleCreateWebhook = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setWhErr(null);
    setOneTimeSecret(null);
    try {
      const res = await createWebhookMutation.mutateAsync({
        name: whName.trim(),
        url: whUrl.trim(),
        eventTypes: WEBHOOK_EVENT_OPTIONS,
        minimumSeverity: whMinSeverity,
        enabled: true,
      });
      setWhName('');
      setWhUrl('');
      setOneTimeSecret(res.oneTimeSigningSecret);
    } catch (err) {
      setWhErr(err instanceof Error ? err.message : 'Failed to create webhook destination.');
    }
  };

  const webhooks = Array.isArray(webhooksQuery.data) ? webhooksQuery.data : [];
  const deliveries = Array.isArray(deliveriesQuery.data) ? deliveriesQuery.data : [];

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <BellRing className="h-4 w-4 text-primary" />
            Notification Preferences
          </CardTitle>
          <CardDescription>
            Configure your personal alert channels and severity filters for this organization.
            Critical security events are always preserved in-app.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {prefsQuery.isLoading || !prefsDraft ? (
            <LoadingState label="Loading notification preferences..." />
          ) : prefsQuery.isError ? (
            <ErrorState message={prefsQuery.error.message} />
          ) : (
            <form onSubmit={handleSavePreferences} className="space-y-4">
              {prefsErr ? (
                <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
                  {prefsErr}
                </div>
              ) : null}
              {prefsMsg ? (
                <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
                  {prefsMsg}
                </div>
              ) : null}

              <div className="grid gap-3 md:grid-cols-3">
                <label className="flex items-center gap-2 rounded border border-border p-3 text-xs">
                  <input
                    type="checkbox"
                    checked={prefsDraft.inAppEnabled}
                    onChange={(e) =>
                      setPrefsDraft((p) => (p ? { ...p, inAppEnabled: e.target.checked } : p))
                    }
                  />
                  In-app notifications
                </label>
                <label className="flex items-center gap-2 rounded border border-border p-3 text-xs">
                  <input
                    type="checkbox"
                    checked={prefsDraft.emailEnabled}
                    onChange={(e) =>
                      setPrefsDraft((p) => (p ? { ...p, emailEnabled: e.target.checked } : p))
                    }
                  />
                  Email notifications
                </label>
                <div>
                  <label className="mb-1 block text-xs font-medium text-muted-foreground">
                    Minimum Severity
                  </label>
                  <Select
                    value={prefsDraft.minimumSeverity}
                    onChange={(e) =>
                      setPrefsDraft((p) =>
                        p ? { ...p, minimumSeverity: e.target.value as Severity } : p
                      )
                    }
                  >
                    <option value={Severity.CRITICAL}>Critical</option>
                    <option value={Severity.HIGH}>High</option>
                    <option value={Severity.MEDIUM}>Medium</option>
                    <option value={Severity.LOW}>Low</option>
                    <option value={Severity.INFO}>Info</option>
                  </Select>
                </div>
              </div>

              <div className="grid gap-2 sm:grid-cols-2 md:grid-cols-3">
                {(Object.keys(CATEGORY_LABELS) as NotificationCategory[]).map((cat) => (
                  <label
                    key={cat}
                    className="flex items-center gap-2 rounded border border-border p-2.5 text-xs"
                  >
                    <input
                      type="checkbox"
                      checked={prefsDraft.enabledCategories[cat]}
                      onChange={(e) =>
                        setPrefsDraft((p) =>
                          p
                            ? {
                                ...p,
                                enabledCategories: {
                                  ...p.enabledCategories,
                                  [cat]: e.target.checked,
                                },
                              }
                            : p
                        )
                      }
                    />
                    {CATEGORY_LABELS[cat]}
                  </label>
                ))}
              </div>

              <div className="flex justify-end">
                <Button type="submit" size="sm" disabled={updatePrefsMutation.isPending}>
                  {updatePrefsMutation.isPending ? 'Saving...' : 'Save Preferences'}
                </Button>
              </div>
            </form>
          )}
        </CardContent>
      </Card>

      {allowWebhooks ? (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Webhook className="h-4 w-4 text-primary" />
              Organization Alert Webhooks
            </CardTitle>
            <CardDescription>
              Configure HTTPS webhook destinations for signed security event notifications.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {whErr ? (
              <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
                {whErr}
              </div>
            ) : null}
            {oneTimeSecret ? (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
                <p className="font-semibold">
                  One-time Webhook Signing Secret (store securely; it will not be shown again):
                </p>
                <code className="mt-1 block break-all font-mono">{oneTimeSecret}</code>
              </div>
            ) : null}

            <form onSubmit={handleCreateWebhook} className="grid gap-3 md:grid-cols-4">
              <Input
                required
                placeholder="Destination name (e.g. SIEM)"
                value={whName}
                onChange={(e) => setWhName(e.target.value)}
              />
              <Input
                required
                type="url"
                placeholder="https://hooks.example.com/vibeshield"
                value={whUrl}
                onChange={(e) => setWhUrl(e.target.value)}
                className="md:col-span-2"
              />
              <div className="flex gap-2">
                <Select
                  value={whMinSeverity}
                  onChange={(e) => setWhMinSeverity(e.target.value as Severity)}
                >
                  <option value={Severity.CRITICAL}>Critical</option>
                  <option value={Severity.HIGH}>High</option>
                  <option value={Severity.MEDIUM}>Medium</option>
                  <option value={Severity.LOW}>Low</option>
                </Select>
                <Button type="submit" disabled={createWebhookMutation.isPending}>
                  Add
                </Button>
              </div>
            </form>

            {webhooks.length === 0 ? (
              <EmptyState
                title="No webhook destinations configured"
                description="Add an HTTPS webhook endpoint to receive signed VibeShield security alerts."
              />
            ) : (
              <div className="space-y-2">
                {webhooks.map((wh) => (
                  <div
                    key={wh.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border p-3 text-xs"
                  >
                    <div>
                      <p className="font-semibold">
                        {wh.name}{' '}
                        <Badge variant={wh.enabled ? 'success' : 'neutral'}>
                          {wh.enabled ? 'Enabled' : 'Disabled'}
                        </Badge>
                      </p>
                      <p className="font-mono text-muted-foreground">
                        {wh.url} · Secret: {wh.signingSecretPreview}
                      </p>
                      {wh.lastDeliveryStatus ? (
                        <p className="text-muted-foreground">
                          Last delivery: {wh.lastDeliveryStatus}
                          {wh.lastDeliveryAt ? ` (${formatDateTime(wh.lastDeliveryAt)})` : ''}
                        </p>
                      ) : null}
                    </div>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={updateWebhookMutation.isPending}
                      onClick={() =>
                        void updateWebhookMutation.mutateAsync({
                          webhookId: wh.id,
                          input: { enabled: !wh.enabled },
                        })
                      }
                    >
                      {wh.enabled ? 'Disable' : 'Enable'}
                    </Button>
                  </div>
                ))}
              </div>
            )}

            {deliveries.length > 0 ? (
              <div className="border-t border-border pt-3">
                <p className="mb-2 text-xs font-semibold">Recent Webhook Deliveries</p>
                <div className="space-y-1.5 text-xs">
                  {deliveries.slice(0, 10).map((d) => (
                    <div
                      key={d.id}
                      className="flex items-center justify-between rounded border border-border px-2.5 py-1.5"
                    >
                      <span>
                        <Badge variant={d.status === 'DELIVERED' ? 'success' : 'warning'}>
                          {d.status}
                        </Badge>{' '}
                        <span className="font-mono">{d.eventType}</span>
                        {d.httpStatus ? ` (HTTP ${d.httpStatus})` : ''}
                      </span>
                      <span className="text-muted-foreground">{formatDateTime(d.createdAt)}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
