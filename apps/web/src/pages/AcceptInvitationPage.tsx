import * as React from 'react';
import { CheckCircle2, MailCheck, ShieldAlert } from 'lucide-react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, ErrorState, LoadingState } from '@/components/ui/state-panels';
import {
  useAcceptInvitationMutation,
  useInspectInvitationQuery,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';

export function AcceptInvitationPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const token = searchParams.get('token');
  const setSelectedOrganizationId = useAuthStore((s) => s.setSelectedOrganizationId);

  const inspectQuery = useInspectInvitationQuery(token);
  const acceptMutation = useAcceptInvitationMutation();
  const [acceptError, setAcceptError] = React.useState<string | null>(null);
  const [acceptedOrgId, setAcceptedOrgId] = React.useState<string | null>(null);

  if (!token || token.trim().length === 0) {
    return (
      <EmptyState
        title="Missing invitation token"
        description="Open the invitation link provided by your organization administrator."
        action={
          <Link to="/" className="text-xs font-medium text-emerald-400 hover:underline">
            Return to Overview
          </Link>
        }
      />
    );
  }

  if (inspectQuery.isLoading) {
    return <LoadingState label="Validating organization invitation..." />;
  }

  if (inspectQuery.isError) {
    return (
      <ErrorState
        title="Invalid or unavailable invitation"
        message={inspectQuery.error.message}
        onRetry={() => void inspectQuery.refetch()}
      />
    );
  }

  const invitation = inspectQuery.data;
  if (!invitation) {
    return (
      <EmptyState
        title="Invitation not found"
        description="This invitation link is invalid or has already been removed."
      />
    );
  }

  const isPending = invitation.status === 'PENDING';

  const handleAccept = async () => {
    setAcceptError(null);
    try {
      const membership = await acceptMutation.mutateAsync(token);
      setSelectedOrganizationId(membership.organizationId);
      setAcceptedOrgId(membership.organizationId);
      setTimeout(() => navigate('/settings'), 100);
    } catch (err) {
      setAcceptError(err instanceof Error ? err.message : 'Unable to accept invitation.');
    }
  };

  return (
    <div className="mx-auto max-w-lg py-6">
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <MailCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <CardTitle>Organization Invitation</CardTitle>
          </div>
          <CardDescription>
            Review the organization and assigned role before joining
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-xs">
          <div className="flex flex-col gap-2 rounded-md border border-zinc-800 bg-zinc-950/60 p-3">
            <div className="flex justify-between">
              <span className="text-zinc-400">Organization</span>
              <span className="font-semibold text-zinc-100">{invitation.organizationName}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-zinc-400">Assigned Role</span>
              <Badge variant="info">{invitation.role}</Badge>
            </div>
            <div className="flex justify-between">
              <span className="text-zinc-400">Invited Email</span>
              <span className="font-mono text-zinc-200">{invitation.invitedEmailMasked}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-zinc-400">Status</span>
              <Badge variant={isPending ? 'warning' : 'neutral'}>{invitation.status}</Badge>
            </div>
            <div className="flex justify-between">
              <span className="text-zinc-400">Expires</span>
              <span className="text-zinc-300">{formatDateTime(invitation.expiresAt)}</span>
            </div>
          </div>

          {acceptError ? <ErrorState title="Acceptance failed" message={acceptError} /> : null}

          {acceptedOrgId ? (
            <div className="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-950/20 p-3 text-emerald-200">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              Invitation accepted. Redirecting to organization settings...
            </div>
          ) : isPending ? (
            <Button disabled={acceptMutation.isPending} onClick={() => void handleAccept()}>
              {acceptMutation.isPending ? 'Joining Organization...' : 'Accept Invitation'}
            </Button>
          ) : (
            <div className="flex items-center gap-2 rounded-md border border-zinc-800 bg-zinc-950/60 p-3 text-zinc-400">
              <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              This invitation is {invitation.status.toLowerCase()} and can no longer be accepted.
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
