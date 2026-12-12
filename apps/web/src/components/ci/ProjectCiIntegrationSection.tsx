import * as React from 'react';
import { GitPullRequest, KeyRound, Terminal } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { EmptyState } from '@/components/ui/state-panels';
import {
  useCreateProjectCiTokenMutation,
  useProjectCiScansQuery,
  useProjectCiTokensQuery,
  useRevokeProjectCiTokenMutation,
} from '@/hooks/use-security-queries';
import { formatDateTime, formatShortSha } from '@/lib/utils';
import { canManagePolicies, type OrganizationRole, type SecurityGateOutcome } from '@/types/api';

function gateBadgeVariant(
  outcome: SecurityGateOutcome
): 'success' | 'warning' | 'danger' | 'neutral' {
  if (outcome === 'PASSED') return 'success';
  if (outcome === 'WARNING') return 'warning';
  if (outcome === 'BLOCKED' || outcome === 'ERROR') return 'danger';
  return 'neutral';
}

interface ProjectCiIntegrationSectionProps {
  organizationId: string;
  projectId: string;
  actorRole: OrganizationRole | null | undefined;
}

export function ProjectCiIntegrationSection({
  organizationId,
  projectId,
  actorRole,
}: ProjectCiIntegrationSectionProps) {
  const allowManageTokens = canManagePolicies(actorRole);
  const tokensQuery = useProjectCiTokensQuery(organizationId, projectId, allowManageTokens);
  const ciScansQuery = useProjectCiScansQuery(organizationId, projectId);
  const createTokenMutation = useCreateProjectCiTokenMutation(organizationId, projectId);
  const revokeTokenMutation = useRevokeProjectCiTokenMutation(organizationId, projectId);

  const [tokenName, setTokenName] = React.useState('');
  const [oneTimeToken, setOneTimeToken] = React.useState<string | null>(null);
  const [tokenError, setTokenError] = React.useState<string | null>(null);

  const tokens = Array.isArray(tokensQuery.data) ? tokensQuery.data : [];
  const ciScans = Array.isArray(ciScansQuery.data) ? ciScansQuery.data : [];

  const handleCreateToken = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setTokenError(null);
    setOneTimeToken(null);
    try {
      const res = await createTokenMutation.mutateAsync({
        name: tokenName.trim(),
        expiresInDays: 90,
      });
      setTokenName('');
      setOneTimeToken(res.oneTimeToken);
    } catch (err) {
      setTokenError(err instanceof Error ? err.message : 'Failed to create CI token.');
    }
  };

  const workflowYaml = `name: VibeShield Security Gate
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Run VibeShield Security Gate
        env:
          VIBESHIELD_API_URL: \${{ vars.VIBESHIELD_API_URL }}
          VIBESHIELD_ORG_ID: ${organizationId}
          VIBESHIELD_PROJECT_ID: ${projectId}
          VIBESHIELD_CI_TOKEN: \${{ secrets.VIBESHIELD_CI_TOKEN }}
          VIBESHIELD_COMMIT_SHA: \${{ github.event.pull_request.head.sha || github.sha }}
          VIBESHIELD_BRANCH: \${{ github.head_ref || github.ref_name }}
          VIBESHIELD_PR_NUMBER: \${{ github.event.pull_request.number }}
        run: npx --yes @vibeshield/ci-cli`;

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Terminal className="h-4 w-4 text-primary" />
            CI/CD Security Gate Setup
          </CardTitle>
          <CardDescription>
            Trigger VibeShield scans from GitHub Actions and enforce policy gates on pull requests
            and pushes.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <pre className="overflow-x-auto rounded-md border border-zinc-800 bg-zinc-950 p-3 text-[11px] text-zinc-300">
            <code>{workflowYaml}</code>
          </pre>

          {allowManageTokens ? (
            <div className="space-y-3 border-t border-border pt-3">
              <p className="flex items-center gap-1.5 text-xs font-semibold">
                <KeyRound className="h-3.5 w-3.5 text-primary" />
                Project CI Tokens
              </p>

              {tokenError ? (
                <div className="rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive">
                  {tokenError}
                </div>
              ) : null}

              {oneTimeToken ? (
                <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
                  <p className="font-semibold">
                    One-time CI Token (save in GitHub Secrets as VIBESHIELD_CI_TOKEN):
                  </p>
                  <code className="mt-1 block break-all font-mono">{oneTimeToken}</code>
                </div>
              ) : null}

              <form onSubmit={handleCreateToken} className="flex gap-2">
                <Input
                  required
                  minLength={2}
                  placeholder="Token label (e.g. GitHub Actions)"
                  value={tokenName}
                  onChange={(e) => setTokenName(e.target.value)}
                />
                <Button type="submit" size="sm" disabled={createTokenMutation.isPending}>
                  Create Token
                </Button>
              </form>

              {tokens.length > 0 ? (
                <div className="space-y-1.5 text-xs">
                  {tokens.map((t) => (
                    <div
                      key={t.id}
                      className="flex items-center justify-between rounded border border-border px-2.5 py-1.5"
                    >
                      <div>
                        <span className="font-medium">{t.name}</span>{' '}
                        <span className="font-mono text-muted-foreground">{t.tokenPrefix}</span>
                        {t.revokedAt ? (
                          <Badge variant="neutral" className="ml-2">
                            Revoked
                          </Badge>
                        ) : null}
                      </div>
                      {!t.revokedAt ? (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-6 px-2 text-xs text-destructive"
                          disabled={revokeTokenMutation.isPending}
                          onClick={() => void revokeTokenMutation.mutateAsync(t.id)}
                        >
                          Revoke
                        </Button>
                      ) : null}
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">
              CI token creation requires Organization OWNER or ADMIN permissions.
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <GitPullRequest className="h-4 w-4 text-primary" />
            Recent CI Scans &amp; Security Gates
          </CardTitle>
          <CardDescription>
            Automated CI scans, commit SHAs, pull request references, and gate outcomes.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {ciScans.length === 0 ? (
            <EmptyState
              title="No CI scans recorded yet"
              description="Configure the GitHub Actions workflow to trigger automated scans on pull requests and pushes."
            />
          ) : (
            <div className="space-y-2">
              {ciScans.map((s) => (
                <div key={s.id} className="rounded-md border border-border p-3 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {s.gateResult ? (
                        <Badge variant={gateBadgeVariant(s.gateResult.outcome)}>
                          {s.gateResult.outcome}
                        </Badge>
                      ) : (
                        <Badge variant="neutral">PENDING</Badge>
                      )}
                      <span className="font-mono text-zinc-300">{formatShortSha(s.commitSha)}</span>
                      <span className="text-muted-foreground">({s.branch})</span>
                      {s.pullRequestNumber ? (
                        <Badge variant="info">PR #{s.pullRequestNumber}</Badge>
                      ) : null}
                    </div>
                    <Link to={`/scans/${s.scanId}`} className="text-emerald-400 hover:underline">
                      View scan →
                    </Link>
                  </div>
                  {s.gateResult && s.gateResult.reasons.length > 0 ? (
                    <p className="text-muted-foreground">{s.gateResult.reasons[0]?.message}</p>
                  ) : null}
                  <p className="text-[11px] text-muted-foreground">
                    PR feedback: {s.prFeedbackStatus} · {formatDateTime(s.createdAt)}
                  </p>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
