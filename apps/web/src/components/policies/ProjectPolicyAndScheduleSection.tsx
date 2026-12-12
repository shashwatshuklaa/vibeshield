import * as React from 'react';
import { CalendarClock, Lock, ShieldCheck } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { ErrorState, LoadingState } from '@/components/ui/state-panels';
import {
  useProjectEffectivePolicyQuery,
  useProjectScheduleQuery,
  useUpdateProjectPolicyOverrideMutation,
  useUpdateProjectScheduleMutation,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import {
  canManageProjects,
  type OrganizationRole,
  type PolicyEnforcementMode,
  type PolicyScannerName,
  type ScanScheduleFrequency,
} from '@/types/api';
import { Severity } from '@vibeshield/types';

const COMMON_TIMEZONES = [
  'UTC',
  'America/New_York',
  'America/Chicago',
  'America/Los_Angeles',
  'Europe/London',
  'Europe/Berlin',
  'Asia/Kolkata',
  'Asia/Tokyo',
  'Australia/Sydney',
];

const WEEKDAYS = [
  { value: 0, label: 'Sunday' },
  { value: 1, label: 'Monday' },
  { value: 2, label: 'Tuesday' },
  { value: 3, label: 'Wednesday' },
  { value: 4, label: 'Thursday' },
  { value: 5, label: 'Friday' },
  { value: 6, label: 'Saturday' },
];

interface ProjectPolicyAndScheduleSectionProps {
  organizationId: string;
  projectId: string;
  actorRole: OrganizationRole | null | undefined;
}

export function ProjectPolicyAndScheduleSection({
  organizationId,
  projectId,
  actorRole,
}: ProjectPolicyAndScheduleSectionProps) {
  const allowEdit = canManageProjects(actorRole);
  const policyQuery = useProjectEffectivePolicyQuery(organizationId, projectId);
  const scheduleQuery = useProjectScheduleQuery(organizationId, projectId);
  const updatePolicyMutation = useUpdateProjectPolicyOverrideMutation(organizationId, projectId);
  const updateScheduleMutation = useUpdateProjectScheduleMutation(organizationId, projectId);

  const [overrideEnforcement, setOverrideEnforcement] = React.useState<
    PolicyEnforcementMode | 'INHERIT'
  >('INHERIT');
  const [overrideBlocking, setOverrideBlocking] = React.useState<string>('INHERIT');
  const [overrideDefaultBranchOnly, setOverrideDefaultBranchOnly] = React.useState<
    'INHERIT' | 'true' | 'false'
  >('INHERIT');
  const [overrideScanners, setOverrideScanners] = React.useState<
    Partial<Record<PolicyScannerName, boolean>>
  >({});
  const [policyMsg, setPolicyMsg] = React.useState<string | null>(null);
  const [policyErr, setPolicyErr] = React.useState<string | null>(null);

  const [schedEnabled, setSchedEnabled] = React.useState(false);
  const [schedFrequency, setSchedFrequency] = React.useState<ScanScheduleFrequency>('DAILY');
  const [schedDayOfWeek, setSchedDayOfWeek] = React.useState<number>(1);
  const [schedTimeOfDay, setSchedTimeOfDay] = React.useState('02:00');
  const [schedTimezone, setSchedTimezone] = React.useState('UTC');
  const [schedBranch, setSchedBranch] = React.useState('');
  const [schedMsg, setSchedMsg] = React.useState<string | null>(null);
  const [schedErr, setSchedErr] = React.useState<string | null>(null);

  React.useEffect(() => {
    const bundle = policyQuery.data;
    if (!bundle?.projectOverride) return;
    setOverrideEnforcement(bundle.projectOverride.enforcementMode ?? 'INHERIT');
    setOverrideBlocking(
      bundle.projectOverride.severity?.blockingSeverity === undefined
        ? 'INHERIT'
        : bundle.projectOverride.severity.blockingSeverity === null
          ? 'NONE'
          : bundle.projectOverride.severity.blockingSeverity
    );
    setOverrideDefaultBranchOnly(
      bundle.projectOverride.scan?.defaultBranchOnly === undefined
        ? 'INHERIT'
        : bundle.projectOverride.scan.defaultBranchOnly
          ? 'true'
          : 'false'
    );
    setOverrideScanners(bundle.projectOverride.scanners?.enabled ?? {});
  }, [policyQuery.data]);

  React.useEffect(() => {
    const s = scheduleQuery.data;
    if (!s || typeof s.enabled !== 'boolean') return;
    setSchedEnabled(s.enabled);
    setSchedFrequency(s.frequency);
    setSchedDayOfWeek(s.dayOfWeek ?? 1);
    setSchedTimeOfDay(s.timeOfDay);
    setSchedTimezone(s.timezone);
    setSchedBranch(s.branch ?? '');
  }, [scheduleQuery.data]);

  if (policyQuery.isLoading || scheduleQuery.isLoading) {
    return <LoadingState label="Loading project policy and schedule..." />;
  }

  if (policyQuery.isError) {
    return (
      <ErrorState message={policyQuery.error.message} onRetry={() => void policyQuery.refetch()} />
    );
  }

  if (scheduleQuery.isError) {
    return (
      <ErrorState
        message={scheduleQuery.error.message}
        onRetry={() => void scheduleQuery.refetch()}
      />
    );
  }

  const bundle = policyQuery.data;
  const schedule = scheduleQuery.data;
  if (
    !bundle?.organizationPolicy ||
    !bundle?.effectivePolicy ||
    !bundle?.projectOverride ||
    !schedule ||
    typeof schedule.enabled !== 'boolean'
  ) {
    return null;
  }
  const { organizationPolicy, effectivePolicy } = bundle;
  const locks = organizationPolicy.mandatoryRestrictions;

  const handleSaveOverrides = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setPolicyMsg(null);
    setPolicyErr(null);
    try {
      await updatePolicyMutation.mutateAsync({
        scanners: { enabled: overrideScanners },
        severity:
          overrideBlocking === 'INHERIT'
            ? {}
            : {
                blockingSeverity:
                  overrideBlocking === 'NONE' ? null : (overrideBlocking as Severity),
              },
        scan:
          overrideDefaultBranchOnly === 'INHERIT'
            ? {}
            : { defaultBranchOnly: overrideDefaultBranchOnly === 'true' },
        ...(overrideEnforcement !== 'INHERIT' ? { enforcementMode: overrideEnforcement } : {}),
      });
      setPolicyMsg('Project policy configuration saved.');
    } catch (err) {
      setPolicyErr(err instanceof Error ? err.message : 'Failed to save project overrides.');
    }
  };

  const handleSaveSchedule = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setSchedMsg(null);
    setSchedErr(null);
    try {
      await updateScheduleMutation.mutateAsync({
        enabled: schedEnabled,
        frequency: schedFrequency,
        dayOfWeek: schedFrequency === 'WEEKLY' ? schedDayOfWeek : null,
        timeOfDay: schedTimeOfDay,
        timezone: schedTimezone,
        branch: schedBranch.trim() ? schedBranch.trim() : null,
      });
      setSchedMsg('Project scan schedule updated.');
    } catch (err) {
      setSchedErr(err instanceof Error ? err.message : 'Failed to update scan schedule.');
    }
  };

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldCheck className="h-4 w-4 text-primary" />
                Effective Security Policy
              </CardTitle>
              <CardDescription>
                Inherited from Organization v{effectivePolicy.organizationPolicyVersion}
                {effectivePolicy.projectOverrideVersion
                  ? ` + Project Override v${effectivePolicy.projectOverrideVersion}`
                  : ''}
              </CardDescription>
            </div>
            <Badge variant={effectivePolicy.enforcementMode === 'ENFORCED' ? 'info' : 'warning'}>
              {effectivePolicy.enforcementMode}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {policyErr && (
            <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
              {policyErr}
            </div>
          )}
          {policyMsg && (
            <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
              {policyMsg}
            </div>
          )}

          <div className="rounded-md border border-border bg-muted/30 p-3 text-xs space-y-1">
            <p className="font-semibold">Effective Configuration</p>
            <p className="text-muted-foreground">
              Enabled scanners:{' '}
              {(['semgrep', 'gitleaks', 'trivy', 'osv'] as PolicyScannerName[])
                .filter((s) => effectivePolicy.scanners.enabled[s])
                .join(', ')}
            </p>
            <p className="text-muted-foreground">
              Blocking severity: {effectivePolicy.severity.blockingSeverity ?? 'None'} · Default
              branch only: {effectivePolicy.scan.defaultBranchOnly ? 'Yes' : 'No'}
            </p>
          </div>

          <form onSubmit={handleSaveOverrides} className="space-y-4">
            <div className="space-y-2">
              <p className="flex items-center gap-1.5 text-xs font-semibold">
                Scanner Overrides
                {locks.lockScanners && (
                  <Badge variant="warning" className="gap-1">
                    <Lock className="h-3 w-3" /> Locked by Org
                  </Badge>
                )}
              </p>
              <div className="grid grid-cols-2 gap-2 text-xs">
                {(['semgrep', 'gitleaks', 'trivy', 'osv'] as PolicyScannerName[]).map((s) => {
                  const orgDisabled = !organizationPolicy.scanners.enabled[s];
                  const orgRequired = organizationPolicy.scanners.required[s];
                  const locked = locks.lockScanners || orgDisabled || orgRequired;
                  const effectiveChecked =
                    overrideScanners[s] ?? organizationPolicy.scanners.enabled[s];
                  return (
                    <label
                      key={s}
                      className="flex items-center justify-between rounded border border-border p-2"
                    >
                      <span className="capitalize">{s}</span>
                      <input
                        type="checkbox"
                        disabled={!allowEdit || locked}
                        checked={effectiveChecked}
                        onChange={(e) =>
                          setOverrideScanners((prev) => ({ ...prev, [s]: e.target.checked }))
                        }
                      />
                    </label>
                  );
                })}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs font-medium text-muted-foreground">
                  Enforcement {locks.lockEnforcementMode && '(Locked)'}
                </label>
                <Select
                  disabled={!allowEdit || locks.lockEnforcementMode}
                  value={overrideEnforcement}
                  onChange={(e) =>
                    setOverrideEnforcement(e.target.value as PolicyEnforcementMode | 'INHERIT')
                  }
                >
                  <option value="INHERIT">Inherit ({organizationPolicy.enforcementMode})</option>
                  <option value="ENFORCED">Enforced</option>
                  <option value="WARNING">Warning</option>
                </Select>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-muted-foreground">
                  Blocking Severity {locks.lockBlockingSeverity && '(Locked)'}
                </label>
                <Select
                  disabled={!allowEdit || locks.lockBlockingSeverity}
                  value={overrideBlocking}
                  onChange={(e) => setOverrideBlocking(e.target.value)}
                >
                  <option value="INHERIT">
                    Inherit ({organizationPolicy.severity.blockingSeverity ?? 'None'})
                  </option>
                  <option value="NONE">None</option>
                  <option value={Severity.CRITICAL}>Critical</option>
                  <option value={Severity.HIGH}>High</option>
                  <option value={Severity.MEDIUM}>Medium</option>
                  <option value={Severity.LOW}>Low</option>
                </Select>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-muted-foreground">
                  Default Branch Only{' '}
                  {(locks.lockDefaultBranchOnly || organizationPolicy.scan.defaultBranchOnly) &&
                    '(Mandated)'}
                </label>
                <Select
                  disabled={
                    !allowEdit ||
                    locks.lockDefaultBranchOnly ||
                    organizationPolicy.scan.defaultBranchOnly
                  }
                  value={overrideDefaultBranchOnly}
                  onChange={(e) =>
                    setOverrideDefaultBranchOnly(e.target.value as 'INHERIT' | 'true' | 'false')
                  }
                >
                  <option value="INHERIT">
                    Inherit ({organizationPolicy.scan.defaultBranchOnly ? 'Yes' : 'No'})
                  </option>
                  <option value="true">Yes</option>
                  <option value="false">No</option>
                </Select>
              </div>
            </div>

            {allowEdit && (
              <Button type="submit" size="sm" disabled={updatePolicyMutation.isPending}>
                {updatePolicyMutation.isPending ? 'Saving...' : 'Save Project Overrides'}
              </Button>
            )}
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <CalendarClock className="h-4 w-4 text-primary" />
                Scheduled Scans
              </CardTitle>
              <CardDescription>
                Automatically enqueue periodic scans on this project using the organization queue.
              </CardDescription>
            </div>
            <Badge variant={schedule.enabled ? 'success' : 'neutral'}>
              {schedule.enabled ? 'Enabled' : 'Disabled'}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {schedErr && (
            <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
              {schedErr}
            </div>
          )}
          {schedMsg && (
            <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
              {schedMsg}
            </div>
          )}

          <form onSubmit={handleSaveSchedule} className="space-y-3">
            <label className="flex items-center gap-2 text-sm font-medium">
              <input
                type="checkbox"
                disabled={!allowEdit}
                checked={schedEnabled}
                onChange={(e) => setSchedEnabled(e.target.checked)}
              />
              Enable scheduled scans
            </label>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-muted-foreground">
                  Frequency
                </label>
                <Select
                  disabled={!allowEdit}
                  value={schedFrequency}
                  onChange={(e) => setSchedFrequency(e.target.value as ScanScheduleFrequency)}
                >
                  <option value="DAILY">Daily</option>
                  <option value="WEEKLY">Weekly</option>
                </Select>
              </div>

              {schedFrequency === 'WEEKLY' && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-muted-foreground">
                    Day of Week
                  </label>
                  <Select
                    disabled={!allowEdit}
                    value={String(schedDayOfWeek)}
                    onChange={(e) => setSchedDayOfWeek(Number(e.target.value))}
                  >
                    {WEEKDAYS.map((d) => (
                      <option key={d.value} value={String(d.value)}>
                        {d.label}
                      </option>
                    ))}
                  </Select>
                </div>
              )}

              <div>
                <label className="mb-1 block text-xs font-medium text-muted-foreground">
                  Time (HH:MM)
                </label>
                <Input
                  type="time"
                  disabled={!allowEdit}
                  value={schedTimeOfDay}
                  onChange={(e) => setSchedTimeOfDay(e.target.value)}
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-muted-foreground">
                  Timezone
                </label>
                <Select
                  disabled={!allowEdit}
                  value={schedTimezone}
                  onChange={(e) => setSchedTimezone(e.target.value)}
                >
                  {COMMON_TIMEZONES.map((tz) => (
                    <option key={tz} value={tz}>
                      {tz}
                    </option>
                  ))}
                </Select>
              </div>

              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-muted-foreground">
                  Target Branch (optional, defaults to repository default branch)
                </label>
                <Input
                  disabled={!allowEdit}
                  placeholder="Default repository branch"
                  value={schedBranch}
                  onChange={(e) => setSchedBranch(e.target.value)}
                />
              </div>
            </div>

            <div className="rounded-md border border-border bg-muted/30 p-3 text-xs space-y-1">
              <p>
                Next scheduled run:{' '}
                <span className="font-medium">
                  {schedule.nextRunAt ? formatDateTime(schedule.nextRunAt) : 'Not scheduled'}
                </span>
              </p>
              <p className="text-muted-foreground">
                Last execution: {schedule.lastRunStatus}
                {schedule.lastRunAt ? ` (${formatDateTime(schedule.lastRunAt)})` : ''}
              </p>
              {schedule.lastRunMessage && (
                <p className="text-muted-foreground">{schedule.lastRunMessage}</p>
              )}
            </div>

            {allowEdit && (
              <Button type="submit" size="sm" disabled={updateScheduleMutation.isPending}>
                {updateScheduleMutation.isPending ? 'Saving...' : 'Save Schedule'}
              </Button>
            )}
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
