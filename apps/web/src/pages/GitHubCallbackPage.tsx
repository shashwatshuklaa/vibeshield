import * as React from 'react';
import { CheckCircle2, Clock } from 'lucide-react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ErrorState, LoadingState } from '@/components/ui/state-panels';
import { useOrganizationsQuery } from '@/hooks/use-security-queries';
import {
  completeGitHubInstallation,
  discoverUserGitHubInstallations,
} from '@/services/security.service';
import { useAuthStore } from '@/stores/auth-store';
import type { DiscoveredGitHubInstallation } from '@/types/api';

const GITHUB_OAUTH_CONTEXT_KEY = 'vibeshield_github_oauth_ctx';

export function GitHubCallbackPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const orgsQuery = useOrganizationsQuery();

  const [status, setStatus] = React.useState<
    'loading' | 'connected' | 'approval_requested' | 'select_installation' | 'error'
  >('loading');
  const [message, setMessage] = React.useState('');
  const [returnTo, setReturnTo] = React.useState('/integrations');
  const [discovered, setDiscovered] = React.useState<DiscoveredGitHubInstallation[]>([]);
  const [linkState, setLinkState] = React.useState<string | null>(null);
  const [resolvedOrgId, setResolvedOrgId] = React.useState<string | null>(null);

  React.useEffect(() => {
    let active = true;

    const runCallback = async () => {
      let storedOrgId: string | null = null;
      let storedReturnTo = '/integrations';
      try {
        const raw = window.sessionStorage.getItem(GITHUB_OAUTH_CONTEXT_KEY);
        if (raw) {
          const parsed = JSON.parse(raw) as { organizationId?: string; returnTo?: string };
          storedOrgId = parsed.organizationId ?? null;
          storedReturnTo = parsed.returnTo ?? '/integrations';
        }
      } catch {
        // Ignore storage errors.
      }

      const orgId = storedOrgId ?? selectedOrganizationId ?? orgsQuery.data?.[0]?.id ?? null;
      if (!orgId) {
        if (orgsQuery.isLoading) return;
        setStatus('error');
        setMessage('No active organization context was found for this GitHub callback.');
        return;
      }

      setResolvedOrgId(orgId);
      setReturnTo(storedReturnTo);

      const state = searchParams.get('state') ?? '';
      const code = searchParams.get('code') ?? undefined;
      const rawInstallationId = searchParams.get('installation_id');
      const setupAction = searchParams.get('setup_action') as
        'install' | 'update' | 'request' | null;
      const oauthError = searchParams.get('error') ?? undefined;
      const oauthErrorDesc = searchParams.get('error_description') ?? undefined;

      if (!state) {
        setStatus('error');
        setMessage('Missing GitHub authorization state parameter.');
        return;
      }

      try {
        if (code && !rawInstallationId && setupAction !== 'request' && !oauthError) {
          const discoveredRes = await discoverUserGitHubInstallations(orgId, { state, code });
          if (!active) return;
          setDiscovered(discoveredRes.installations);
          setLinkState(discoveredRes.linkState);
          setStatus('select_installation');
          return;
        }

        const result = await completeGitHubInstallation(orgId, {
          state,
          ...(code ? { code } : {}),
          ...(rawInstallationId ? { installationId: Number(rawInstallationId) } : {}),
          ...(setupAction ? { setupAction } : {}),
          ...(oauthError ? { error: oauthError } : {}),
          ...(oauthErrorDesc ? { errorDescription: oauthErrorDesc } : {}),
        });
        if (!active) return;

        if (result.status === 'APPROVAL_REQUESTED') {
          setStatus('approval_requested');
          setMessage(
            result.message ??
              'GitHub App installation is pending organization owner approval on GitHub.'
          );
          return;
        }

        setStatus('connected');
        setMessage(
          `Connected GitHub installation for ${result.installation?.accountLogin ?? 'organization'}.`
        );
      } catch (err) {
        if (!active) return;
        setStatus('error');
        setMessage(
          err instanceof Error ? err.message : 'GitHub installation authorization failed.'
        );
      }
    };

    void runCallback();
    return () => {
      active = false;
    };
  }, [orgsQuery.data, orgsQuery.isLoading, searchParams, selectedOrganizationId]);

  const handleLinkDiscovered = async (githubInstallationId: number) => {
    if (!resolvedOrgId || !linkState) return;
    setStatus('loading');
    try {
      const result = await completeGitHubInstallation(resolvedOrgId, {
        state: linkState,
        installationId: githubInstallationId,
      });
      setStatus('connected');
      setMessage(
        `Connected GitHub installation for ${result.installation?.accountLogin ?? 'organization'}.`
      );
    } catch (err) {
      setStatus('error');
      setMessage(err instanceof Error ? err.message : 'Failed to link GitHub installation.');
    }
  };

  return (
    <div className="mx-auto max-w-lg py-10">
      <Card>
        <CardHeader>
          <CardTitle>GitHub App Authorization</CardTitle>
          <CardDescription>Completing organization installation verification</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {status === 'loading' ? <LoadingState label="Verifying GitHub callback..." /> : null}

          {status === 'connected' ? (
            <div className="flex flex-col gap-3">
              <div className="flex items-center gap-2 text-sm font-medium text-emerald-300">
                <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
                {message}
              </div>
              <Button onClick={() => navigate(returnTo, { replace: true })}>Continue</Button>
            </div>
          ) : null}

          {status === 'approval_requested' ? (
            <div className="flex flex-col gap-3">
              <div className="flex items-center gap-2 text-sm font-medium text-amber-300">
                <Clock className="h-5 w-5" aria-hidden="true" />
                Approval Pending
              </div>
              <p className="text-xs text-zinc-400">{message}</p>
              <Link to={returnTo} className="text-xs font-medium text-emerald-400 hover:underline">
                Return to VibeShield
              </Link>
            </div>
          ) : null}

          {status === 'select_installation' ? (
            <div className="flex flex-col gap-3">
              <p className="text-xs text-zinc-300">
                Select a GitHub App installation to link to this organization:
              </p>
              {discovered.map((inst) => (
                <Button
                  key={inst.githubInstallationId}
                  variant="outline"
                  onClick={() => void handleLinkDiscovered(inst.githubInstallationId)}
                  className="justify-between"
                >
                  <span>{inst.accountLogin}</span>
                  <span className="text-xs text-zinc-400">#{inst.githubInstallationId}</span>
                </Button>
              ))}
            </div>
          ) : null}

          {status === 'error' ? (
            <div className="flex flex-col gap-3">
              <ErrorState title="GitHub authorization failed" message={message} />
              <Link to={returnTo} className="text-xs font-medium text-emerald-400 hover:underline">
                Return to VibeShield
              </Link>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
