import * as React from 'react';
import { History, Lock, ShieldCheck } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { EmptyState, ErrorState, LoadingState } from '@/components/ui/state-panels';
import {
  useOrganizationPolicyQuery,
  usePolicyAuditLogsQuery,
  useUpdateOrganizationPolicyMutation,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import {
  canManagePolicies,
  type OrganizationRole,
  type OrganizationSecurityPolicyView,
  type PolicyEnforcementMode,
  type PolicyFailureHandlingMode,
  type PolicyScannerName,
} from '@/types/api';
import { Severity, type ScanTriggerSource } from '@vibeshield/types';

const SCANNER_LABELS: Record<PolicyScannerName, { label: string; description: string }> = {
  semgrep: { label: 'Semgrep (SAST)', description: 'Static application security analysis' },
  gitleaks: { label: 'Gitleaks (Secrets)', description: 'Credential and secret detection' },
  trivy: { label: 'Trivy (FS & Misconfig)', description: 'Dependency and IaC vulnerability scan' },
  osv: {
    label: 'OSV-Scanner (Deps)',
    description: 'Open-source dependency vulnerability analysis',
  },
};

const TRIGGER_SOURCES: ScanTriggerSource[] = ['manual', 'webhook', 'scheduled', 'system'];

interface OrganizationSecurityPolicySectionProps {
  organizationId: string;
  actorRole: OrganizationRole;
}

export function OrganizationSecurityPolicySection({
  organizationId,
  actorRole,
}: OrganizationSecurityPolicySectionProps) {
  const allowManage = canManagePolicies(actorRole);
  const policyQuery = useOrganizationPolicyQuery(organizationId);
  const historyQuery = usePolicyAuditLogsQuery(organizationId);
  const updateMutation = useUpdateOrganizationPolicyMutation(organizationId);

  const [draft, setDraft] = React.useState<OrganizationSecurityPolicyView | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  React.useEffect(() => {
    const data = policyQuery.data;
    if (data && data.scanners && data.severity && data.scan && data.mandatoryRestrictions) {
      setDraft(structuredClone(data));
    }
  }, [policyQuery.data]);

  if (policyQuery.isLoading || !draft) {
    return <LoadingState label="Loading organization security policy..." />;
  }

  if (policyQuery.isError) {
    return (
      <ErrorState message={policyQuery.error.message} onRetry={() => void policyQuery.refetch()} />
    );
  }

  const handleSave = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setNotice(null);
    setErrorMsg(null);
    try {
      await updateMutation.mutateAsync({
        scanners: draft.scanners,
        severity: draft.severity,
        scan: draft.scan,
        enforcementMode: draft.enforcementMode,
        mandatoryRestrictions: draft.mandatoryRestrictions,
      });
      setNotice('Organization security policy updated.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update security policy.');
    }
  };

  const toggleScannerEnabled = (name: PolicyScannerName) => {
    if (!allowManage) return;
    setDraft((prev) => {
      if (!prev) return prev;
      const nextEnabled = !prev.scanners.enabled[name];
      return {
        ...prev,
        scanners: {
          enabled: { ...prev.scanners.enabled, [name]: nextEnabled },
          required: {
            ...prev.scanners.required,
            [name]: nextEnabled ? prev.scanners.required[name] : false,
          },
        },
      };
    });
  };

  const toggleScannerRequired = (name: PolicyScannerName) => {
    if (!allowManage) return;
    setDraft((prev) => {
      if (!prev) return prev;
      const nextRequired = !prev.scanners.required[name];
      return {
        ...prev,
        scanners: {
          enabled: {
            ...prev.scanners.enabled,
            [name]: nextRequired ? true : prev.scanners.enabled[name],
          },
          required: { ...prev.scanners.required, [name]: nextRequired },
        },
      };
    });
  };

  const toggleTriggerSource = (source: ScanTriggerSource) => {
    if (!allowManage) return;
    setDraft((prev) => {
      if (!prev) return prev;
      const exists = prev.scan.allowedTriggerSources.includes(source);
      const next = exists
        ? prev.scan.allowedTriggerSources.filter((s) => s !== source)
        : [...prev.scan.allowedTriggerSources, source];
      if (next.length === 0) return prev;
      return {
        ...prev,
        scan: { ...prev.scan, allowedTriggerSources: next },
      };
    });
  };

  const history = historyQuery.data ?? [];

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldCheck className="h-4 w-4 text-primary" />
                Organization Security Policy
              </CardTitle>
              <CardDescription>
                Configure scanner requirements, severity thresholds, scan restrictions, and
                enforcement defaults for this organization.
              </CardDescription>
            </div>
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <Badge variant="neutral">v{draft.version}</Badge>
              {draft.isDefault && <Badge variant="info">Default</Badge>}
              {draft.updatedAt && <span>Updated {formatDateTime(draft.updatedAt)}</span>}
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {!allowManage && (
            <div className="mb-4 rounded-md border border-border bg-muted/40 p-3 text-xs text-muted-foreground">
              Read-only view: Organization OWNER or ADMIN permissions are required to modify
              organization-wide security policies.
            </div>
          )}

          {errorMsg && (
            <div className="mb-4 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
              {errorMsg}
            </div>
          )}
          {notice && (
            <div className="mb-4 rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
              {notice}
            </div>
          )}

          <form onSubmit={handleSave} className="space-y-6">
            <div>
              <h3 className="mb-2 text-sm font-semibold">Scanner Configuration</h3>
              <div className="grid gap-3 md:grid-cols-2">
                {(['semgrep', 'gitleaks', 'trivy', 'osv'] as PolicyScannerName[]).map((name) => (
                  <div
                    key={name}
                    className="flex items-center justify-between rounded-md border border-border p-3"
                  >
                    <div>
                      <p className="text-sm font-medium">{SCANNER_LABELS[name].label}</p>
                      <p className="text-xs text-muted-foreground">
                        {SCANNER_LABELS[name].description}
                      </p>
                    </div>
                    <div className="flex items-center gap-3 text-xs">
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          disabled={!allowManage}
                          checked={draft.scanners.enabled[name]}
                          onChange={() => toggleScannerEnabled(name)}
                        />
                        Enabled
                      </label>
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          disabled={!allowManage}
                          checked={draft.scanners.required[name]}
                          onChange={() => toggleScannerRequired(name)}
                        />
                        Required
                      </label>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="grid gap-4 md:grid-cols-3">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Enforcement Mode
                </label>
                <Select
                  disabled={!allowManage}
                  value={draft.enforcementMode}
                  onChange={(e) =>
                    setDraft((p) =>
                      p ? { ...p, enforcementMode: e.target.value as PolicyEnforcementMode } : p
                    )
                  }
                >
                  <option value="ENFORCED">Enforced (Block violations)</option>
                  <option value="WARNING">Warning-only (Allow with warning)</option>
                </Select>
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Minimum Alert Severity
                </label>
                <Select
                  disabled={!allowManage}
                  value={draft.severity.minimumAlertSeverity}
                  onChange={(e) =>
                    setDraft((p) =>
                      p
                        ? {
                            ...p,
                            severity: {
                              ...p.severity,
                              minimumAlertSeverity: e.target.value as Severity,
                            },
                          }
                        : p
                    )
                  }
                >
                  <option value={Severity.CRITICAL}>Critical</option>
                  <option value={Severity.HIGH}>High</option>
                  <option value={Severity.MEDIUM}>Moderate (Medium)</option>
                  <option value={Severity.LOW}>Low</option>
                  <option value={Severity.INFO}>Info</option>
                </Select>
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Blocking Severity
                </label>
                <Select
                  disabled={!allowManage}
                  value={draft.severity.blockingSeverity ?? 'NONE'}
                  onChange={(e) =>
                    setDraft((p) =>
                      p
                        ? {
                            ...p,
                            severity: {
                              ...p.severity,
                              blockingSeverity:
                                e.target.value === 'NONE' ? null : (e.target.value as Severity),
                            },
                          }
                        : p
                    )
                  }
                >
                  <option value="NONE">None</option>
                  <option value={Severity.CRITICAL}>Critical</option>
                  <option value={Severity.HIGH}>High</option>
                  <option value={Severity.MEDIUM}>Moderate (Medium)</option>
                  <option value={Severity.LOW}>Low</option>
                </Select>
              </div>
            </div>

            <div className="grid gap-4 md:grid-cols-4">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Max Scans / Hour
                </label>
                <Input
                  type="number"
                  min={1}
                  max={1000}
                  disabled={!allowManage}
                  placeholder="Unlimited"
                  value={draft.scan.maxScansPerHour ?? ''}
                  onChange={(e) =>
                    setDraft((p) =>
                      p
                        ? {
                            ...p,
                            scan: {
                              ...p.scan,
                              maxScansPerHour: e.target.value ? Number(e.target.value) : null,
                            },
                          }
                        : p
                    )
                  }
                />
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Max Concurrent Scans
                </label>
                <Input
                  type="number"
                  min={1}
                  max={100}
                  disabled={!allowManage}
                  placeholder="Unlimited"
                  value={draft.scan.maxConcurrentScans ?? ''}
                  onChange={(e) =>
                    setDraft((p) =>
                      p
                        ? {
                            ...p,
                            scan: {
                              ...p.scan,
                              maxConcurrentScans: e.target.value ? Number(e.target.value) : null,
                            },
                          }
                        : p
                    )
                  }
                />
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Stale Scan Threshold (days)
                </label>
                <Input
                  type="number"
                  min={1}
                  max={365}
                  disabled={!allowManage}
                  value={draft.scan.staleScanThresholdDays}
                  onChange={(e) =>
                    setDraft((p) =>
                      p
                        ? {
                            ...p,
                            scan: {
                              ...p.scan,
                              staleScanThresholdDays: Math.max(1, Number(e.target.value) || 14),
                            },
                          }
                        : p
                    )
                  }
                />
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-muted-foreground">
                  Optional Scanner Failure Handling
                </label>
                <Select
                  disabled={!allowManage}
                  value={draft.scan.failureHandling}
                  onChange={(e) =>
                    setDraft((p) =>
                      p
                        ? {
                            ...p,
                            scan: {
                              ...p.scan,
                              failureHandling: e.target.value as PolicyFailureHandlingMode,
                            },
                          }
                        : p
                    )
                  }
                >
                  <option value="FAIL_CLOSED">Fail Closed (Recommended)</option>
                  <option value="ALLOW_OPTIONAL_FAILURE">Allow Optional Failure</option>
                </Select>
              </div>
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              <div className="rounded-md border border-border p-3">
                <p className="mb-2 text-xs font-semibold">Allowed Trigger Sources</p>
                <div className="flex flex-wrap gap-3 text-xs">
                  {TRIGGER_SOURCES.map((src) => (
                    <label key={src} className="flex items-center gap-1.5 capitalize">
                      <input
                        type="checkbox"
                        disabled={!allowManage}
                        checked={draft.scan.allowedTriggerSources.includes(src)}
                        onChange={() => toggleTriggerSource(src)}
                      />
                      {src}
                    </label>
                  ))}
                </div>
                <label className="mt-3 flex items-center gap-2 text-xs">
                  <input
                    type="checkbox"
                    disabled={!allowManage}
                    checked={draft.scan.defaultBranchOnly}
                    onChange={(e) =>
                      setDraft((p) =>
                        p ? { ...p, scan: { ...p.scan, defaultBranchOnly: e.target.checked } } : p
                      )
                    }
                  />
                  Restrict scans to repository default branch only
                </label>
              </div>

              <div className="rounded-md border border-border p-3">
                <p className="mb-2 flex items-center gap-1.5 text-xs font-semibold">
                  <Lock className="h-3.5 w-3.5 text-muted-foreground" />
                  Mandatory Organization Restrictions
                </p>
                <div className="grid gap-1.5 text-xs">
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      disabled={!allowManage}
                      checked={draft.mandatoryRestrictions.lockScanners}
                      onChange={(e) =>
                        setDraft((p) =>
                          p
                            ? {
                                ...p,
                                mandatoryRestrictions: {
                                  ...p.mandatoryRestrictions,
                                  lockScanners: e.target.checked,
                                },
                              }
                            : p
                        )
                      }
                    />
                    Lock scanner enablement (projects cannot disable)
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      disabled={!allowManage}
                      checked={draft.mandatoryRestrictions.lockDefaultBranchOnly}
                      onChange={(e) =>
                        setDraft((p) =>
                          p
                            ? {
                                ...p,
                                mandatoryRestrictions: {
                                  ...p.mandatoryRestrictions,
                                  lockDefaultBranchOnly: e.target.checked,
                                },
                              }
                            : p
                        )
                      }
                    />
                    Lock default-branch-only restriction
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      disabled={!allowManage}
                      checked={draft.mandatoryRestrictions.lockBlockingSeverity}
                      onChange={(e) =>
                        setDraft((p) =>
                          p
                            ? {
                                ...p,
                                mandatoryRestrictions: {
                                  ...p.mandatoryRestrictions,
                                  lockBlockingSeverity: e.target.checked,
                                },
                              }
                            : p
                        )
                      }
                    />
                    Lock blocking severity
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      disabled={!allowManage}
                      checked={draft.mandatoryRestrictions.lockEnforcementMode}
                      onChange={(e) =>
                        setDraft((p) =>
                          p
                            ? {
                                ...p,
                                mandatoryRestrictions: {
                                  ...p.mandatoryRestrictions,
                                  lockEnforcementMode: e.target.checked,
                                },
                              }
                            : p
                        )
                      }
                    />
                    Lock enforcement mode
                  </label>
                </div>
              </div>
            </div>

            {allowManage && (
              <div className="flex justify-end">
                <Button type="submit" disabled={updateMutation.isPending}>
                  {updateMutation.isPending ? 'Saving Policy...' : 'Save Security Policy'}
                </Button>
              </div>
            )}
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <History className="h-4 w-4 text-primary" />
            Policy & Schedule Change History
          </CardTitle>
          <CardDescription>Recent security policy and scan schedule audit events.</CardDescription>
        </CardHeader>
        <CardContent>
          {historyQuery.isLoading ? (
            <LoadingState label="Loading policy history..." />
          ) : historyQuery.isError ? (
            <ErrorState message={historyQuery.error.message} />
          ) : history.length === 0 ? (
            <EmptyState
              title="No policy changes recorded"
              description="Updates to organization policies, project overrides, and schedules appear here."
            />
          ) : (
            <div className="space-y-2">
              {history.map((event) => (
                <div
                  key={event.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border p-3 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <Badge variant="neutral">{event.action}</Badge>
                    {event.previousVersion !== null && event.newVersion !== null && (
                      <span className="text-muted-foreground">
                        v{event.previousVersion} → v{event.newVersion}
                      </span>
                    )}
                    {event.actorUserId && (
                      <span className="text-muted-foreground">Actor: {event.actorUserId}</span>
                    )}
                  </div>
                  <span className="text-muted-foreground">{formatDateTime(event.createdAt)}</span>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
