import * as React from 'react';
import { History, LogOut, MailPlus, Search, ShieldAlert, Trash2, UserCheck } from 'lucide-react';
import { NotificationSettingsSection } from '@/components/notifications/NotificationSettingsSection';
import { OrganizationSecurityPolicySection } from '@/components/policies/OrganizationSecurityPolicySection';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { EmptyState, ErrorState, LoadingState } from '@/components/ui/state-panels';
import { useDebouncedValue } from '@/hooks/use-debounced-value';
import {
  useCreateInvitationMutation,
  useLeaveOrganizationMutation,
  useOrganizationAuditLogsQuery,
  useOrganizationInvitationsQuery,
  useOrganizationMembersQuery,
  useOrganizationsQuery,
  useRemoveMemberMutation,
  useResendInvitationMutation,
  useRevokeInvitationMutation,
  useUpdateMemberRoleMutation,
} from '@/hooks/use-security-queries';
import { formatDateTime } from '@/lib/utils';
import { useAuthStore } from '@/stores/auth-store';
import { canManageMembers, type OrganizationRole } from '@/types/api';

function getAssignableRoles(actorRole: OrganizationRole | null | undefined): OrganizationRole[] {
  if (actorRole === 'OWNER') return ['ADMIN', 'MEMBER', 'VIEWER'];
  if (actorRole === 'ADMIN') return ['MEMBER', 'VIEWER'];
  return [];
}

export function SettingsPage() {
  const user = useAuthStore((s) => s.user);
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const orgsQuery = useOrganizationsQuery();
  const activeOrg =
    (orgsQuery.data ?? []).find((o) => o.id === selectedOrganizationId) ??
    orgsQuery.data?.[0] ??
    null;

  const orgId = activeOrg?.id ?? null;
  const allowManage = canManageMembers(activeOrg?.role);
  const assignableRoles = getAssignableRoles(activeOrg?.role);

  const [memberSearch, setMemberSearch] = React.useState('');
  const debouncedMemberSearch = useDebouncedValue(memberSearch, 250);
  const [memberPage, setMemberPage] = React.useState(1);
  const [inviteEmail, setInviteEmail] = React.useState('');
  const [inviteRole, setInviteRole] = React.useState<OrganizationRole>('MEMBER');
  const [confirmRemoveId, setConfirmRemoveId] = React.useState<string | null>(null);
  const [confirmLeave, setConfirmLeave] = React.useState(false);
  const [actionError, setActionError] = React.useState<string | null>(null);
  const [actionNotice, setActionNotice] = React.useState<string | null>(null);
  const [oneTimeInviteLink, setOneTimeInviteLink] = React.useState<string | null>(null);

  const membersQuery = useOrganizationMembersQuery(orgId, {
    page: memberPage,
    limit: 10,
    ...(debouncedMemberSearch.trim() ? { search: debouncedMemberSearch.trim() } : {}),
  });
  const invitationsQuery = useOrganizationInvitationsQuery(orgId, {
    status: 'PENDING',
    page: 1,
    limit: 25,
  });
  const auditLogsQuery = useOrganizationAuditLogsQuery(orgId);

  const createInviteMutation = useCreateInvitationMutation(orgId);
  const resendInviteMutation = useResendInvitationMutation(orgId);
  const revokeInviteMutation = useRevokeInvitationMutation(orgId);
  const updateRoleMutation = useUpdateMemberRoleMutation(orgId);
  const removeMemberMutation = useRemoveMemberMutation(orgId);
  const leaveOrgMutation = useLeaveOrganizationMutation(orgId);

  const members = membersQuery.data?.members ?? [];
  const membersPagination = membersQuery.data?.pagination;
  const invitations = invitationsQuery.data?.invitations ?? [];
  const auditLogs = auditLogsQuery.data ?? [];

  const handleInviteSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setActionError(null);
    setActionNotice(null);
    setOneTimeInviteLink(null);
    if (!inviteEmail.trim()) {
      setActionError('Enter a valid email address to invite.');
      return;
    }
    try {
      const result = await createInviteMutation.mutateAsync({
        email: inviteEmail.trim(),
        role: inviteRole,
      });
      setInviteEmail('');
      if (result.delivery.delivered) {
        setActionNotice(`Invitation sent to ${result.invitation.email}.`);
      } else {
        setActionNotice(
          result.delivery.reason ??
            'Email delivery provider is not configured. Share the one-time invitation link below.'
        );
        if (result.oneTimeInviteToken) {
          setOneTimeInviteLink(
            `${window.location.origin}/invitations/accept?token=${encodeURIComponent(result.oneTimeInviteToken)}`
          );
        }
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to create invitation.');
    }
  };

  const handleRoleChange = async (membershipId: string, role: OrganizationRole) => {
    setActionError(null);
    setActionNotice(null);
    try {
      await updateRoleMutation.mutateAsync({ membershipId, role });
      setActionNotice('Member role updated.');
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to update member role.');
    }
  };

  const handleRemoveMember = async (membershipId: string) => {
    setActionError(null);
    setActionNotice(null);
    try {
      await removeMemberMutation.mutateAsync(membershipId);
      setConfirmRemoveId(null);
      setActionNotice('Member removed from organization.');
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to remove member.');
    }
  };

  const handleLeaveOrg = async () => {
    setActionError(null);
    setActionNotice(null);
    try {
      await leaveOrgMutation.mutateAsync();
      setConfirmLeave(false);
      setActionNotice('You have left the organization.');
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to leave organization.');
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Settings</h1>
        <p className="text-xs text-zinc-400">
          Account identity, organization access context, and team management
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Authenticated Account</CardTitle>
            <CardDescription>Current session identity</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2 text-xs">
            <div className="flex justify-between border-b border-zinc-800/70 py-2">
              <span className="text-zinc-400">Display Name</span>
              <span className="font-medium text-zinc-100">{user?.displayName ?? '—'}</span>
            </div>
            <div className="flex justify-between border-b border-zinc-800/70 py-2">
              <span className="text-zinc-400">Email</span>
              <span className="font-medium text-zinc-100">{user?.email ?? '—'}</span>
            </div>
            <div className="flex justify-between py-2">
              <span className="text-zinc-400">User ID</span>
              <span className="font-mono text-zinc-300">{user?.id ?? '—'}</span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between gap-2">
            <div>
              <CardTitle>Active Organization</CardTitle>
              <CardDescription>Role-based access control context</CardDescription>
            </div>
            {activeOrg ? (
              confirmLeave ? (
                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="destructive"
                    disabled={leaveOrgMutation.isPending}
                    onClick={() => void handleLeaveOrg()}
                  >
                    Confirm Leave
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => setConfirmLeave(false)}>
                    Cancel
                  </Button>
                </div>
              ) : (
                <Button size="sm" variant="outline" onClick={() => setConfirmLeave(true)}>
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  Leave Organization
                </Button>
              )
            ) : null}
          </CardHeader>
          <CardContent className="flex flex-col gap-2 text-xs">
            <div className="flex justify-between border-b border-zinc-800/70 py-2">
              <span className="text-zinc-400">Organization</span>
              <span className="font-medium text-zinc-100">{activeOrg?.name ?? '—'}</span>
            </div>
            <div className="flex justify-between border-b border-zinc-800/70 py-2">
              <span className="text-zinc-400">Slug</span>
              <span className="font-mono text-zinc-300">{activeOrg?.slug ?? '—'}</span>
            </div>
            <div className="flex justify-between py-2">
              <span className="text-zinc-400">Your Role</span>
              {activeOrg ? <Badge variant="neutral">{activeOrg.role}</Badge> : <span>—</span>}
            </div>
          </CardContent>
        </Card>
      </div>

      {actionError ? (
        <ErrorState title="Team management action failed" message={actionError} />
      ) : null}
      {actionNotice ? (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-950/20 px-3 py-2 text-xs text-emerald-200">
          {actionNotice}
        </div>
      ) : null}
      {oneTimeInviteLink ? (
        <div className="rounded-md border border-amber-500/30 bg-amber-950/20 px-3 py-2 text-xs text-amber-200">
          <div className="font-medium">One-Time Invitation Link (shown once, not persisted):</div>
          <div className="mt-1 break-all font-mono text-[11px]">{oneTimeInviteLink}</div>
        </div>
      ) : null}

      {/* Members Management */}
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <UserCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              Organization Members
            </CardTitle>
            <CardDescription>
              {membersPagination
                ? `${membersPagination.total} member(s) in ${activeOrg?.name ?? 'organization'}`
                : 'Active organization memberships'}
            </CardDescription>
          </div>
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-zinc-500"
              aria-hidden="true"
            />
            <Input
              aria-label="Search members"
              value={memberSearch}
              onChange={(e) => {
                setMemberSearch(e.target.value);
                setMemberPage(1);
              }}
              placeholder="Search name or email..."
              className="w-56 pl-8 text-xs"
            />
          </div>
        </CardHeader>
        <CardContent>
          {!allowManage ? (
            <div className="mb-4 flex items-center gap-2 rounded-md border border-zinc-800 bg-zinc-950/60 p-2.5 text-[11px] text-zinc-400">
              <ShieldAlert className="h-4 w-4 shrink-0 text-zinc-500" aria-hidden="true" />
              Read-only team view ({activeOrg?.role}): inviting members and changing roles requires
              Admin or Owner.
            </div>
          ) : null}

          {membersQuery.isLoading ? (
            <LoadingState label="Loading organization members..." />
          ) : membersQuery.isError ? (
            <ErrorState
              message={membersQuery.error.message}
              onRetry={() => void membersQuery.refetch()}
            />
          ) : members.length === 0 ? (
            <EmptyState
              title="No members match your search"
              description="Clear the search filter to view all organization members."
            />
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-zinc-800 text-zinc-400">
                      <th className="pb-2 pr-3 font-medium">Member</th>
                      <th className="pb-2 pr-3 font-medium">Role</th>
                      <th className="pb-2 pr-3 font-medium">Joined</th>
                      {allowManage ? (
                        <th className="pb-2 text-right font-medium">Actions</th>
                      ) : null}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/70">
                    {members.map((member) => {
                      const isSelf = member.userId === user?.id;
                      const canModifyTarget =
                        allowManage &&
                        !isSelf &&
                        member.role !== 'OWNER' &&
                        !(activeOrg?.role === 'ADMIN' && member.role === 'ADMIN');

                      return (
                        <tr key={member.membershipId} className="hover:bg-zinc-900/40">
                          <td className="py-2.5 pr-3">
                            <div className="font-medium text-zinc-100">
                              {member.displayName} {isSelf ? '(You)' : ''}
                            </div>
                            <div className="text-[11px] text-zinc-500">{member.email}</div>
                          </td>
                          <td className="py-2.5 pr-3">
                            {canModifyTarget ? (
                              <Select
                                aria-label={`Role for ${member.email}`}
                                value={member.role}
                                disabled={updateRoleMutation.isPending}
                                onChange={(e) =>
                                  void handleRoleChange(
                                    member.membershipId,
                                    e.target.value as OrganizationRole
                                  )
                                }
                                className="h-8 w-28 text-xs"
                              >
                                {assignableRoles.map((r) => (
                                  <option key={r} value={r}>
                                    {r}
                                  </option>
                                ))}
                              </Select>
                            ) : (
                              <Badge variant={member.role === 'OWNER' ? 'info' : 'neutral'}>
                                {member.role}
                              </Badge>
                            )}
                          </td>
                          <td className="py-2.5 pr-3 text-[11px] text-zinc-400">
                            {formatDateTime(member.createdAt)}
                          </td>
                          {allowManage ? (
                            <td className="py-2.5 text-right">
                              {canModifyTarget ? (
                                confirmRemoveId === member.membershipId ? (
                                  <div className="inline-flex items-center gap-1.5">
                                    <Button
                                      size="sm"
                                      variant="destructive"
                                      disabled={removeMemberMutation.isPending}
                                      onClick={() => void handleRemoveMember(member.membershipId)}
                                    >
                                      Confirm Remove
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      onClick={() => setConfirmRemoveId(null)}
                                    >
                                      Cancel
                                    </Button>
                                  </div>
                                ) : (
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    onClick={() => setConfirmRemoveId(member.membershipId)}
                                  >
                                    <Trash2
                                      className="h-3.5 w-3.5 text-red-400"
                                      aria-hidden="true"
                                    />
                                    Remove
                                  </Button>
                                )
                              ) : (
                                <span className="text-[11px] text-zinc-500">—</span>
                              )}
                            </td>
                          ) : null}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {membersPagination && membersPagination.totalPages > 1 ? (
                <div className="mt-4 flex items-center justify-between text-xs text-zinc-400">
                  <span>
                    Page {membersPagination.page} of {membersPagination.totalPages}
                  </span>
                  <div className="flex gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={membersPagination.page <= 1}
                      onClick={() => setMemberPage((p) => Math.max(1, p - 1))}
                    >
                      Previous
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={membersPagination.page >= membersPagination.totalPages}
                      onClick={() => setMemberPage((p) => p + 1)}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              ) : null}
            </>
          )}
        </CardContent>
      </Card>

      {/* Invitations */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <MailPlus className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            Invitations
          </CardTitle>
          <CardDescription>
            Invite teammates by email and manage pending organization invitations
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {allowManage ? (
            <form
              onSubmit={(e) => void handleInviteSubmit(e)}
              className="flex flex-col gap-2 sm:flex-row sm:items-end"
            >
              <div className="flex flex-1 flex-col gap-1">
                <label htmlFor="invite-email" className="text-xs font-medium text-zinc-300">
                  Teammate Email
                </label>
                <Input
                  id="invite-email"
                  type="email"
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder="teammate@company.com"
                  className="text-xs"
                />
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor="invite-role" className="text-xs font-medium text-zinc-300">
                  Role
                </label>
                <Select
                  id="invite-role"
                  aria-label="Invitation role"
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as OrganizationRole)}
                  className="w-32 text-xs"
                >
                  {assignableRoles.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </Select>
              </div>
              <Button type="submit" size="sm" disabled={createInviteMutation.isPending}>
                {createInviteMutation.isPending ? 'Sending...' : 'Send Invite'}
              </Button>
            </form>
          ) : null}

          {invitationsQuery.isLoading ? (
            <LoadingState label="Loading pending invitations..." />
          ) : invitationsQuery.isError ? (
            <ErrorState
              message={invitationsQuery.error.message}
              onRetry={() => void invitationsQuery.refetch()}
            />
          ) : invitations.length === 0 ? (
            <EmptyState
              title="No pending invitations"
              description="Pending invitations sent to new teammates will appear here."
            />
          ) : (
            <ul className="divide-y divide-zinc-800/70 text-xs">
              {invitations.map((inv) => {
                const canActOnInv =
                  allowManage && !(activeOrg?.role === 'ADMIN' && inv.role === 'ADMIN');
                return (
                  <li
                    key={inv.id}
                    className="flex flex-col gap-2 py-2.5 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-zinc-100">{inv.email}</span>
                        <Badge variant="neutral">{inv.role}</Badge>
                        <Badge variant="warning">{inv.status}</Badge>
                      </div>
                      <div className="text-[11px] text-zinc-500">
                        Expires {formatDateTime(inv.expiresAt)}
                      </div>
                    </div>
                    {canActOnInv ? (
                      <div className="flex items-center gap-2">
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={resendInviteMutation.isPending}
                          onClick={() => {
                            setActionError(null);
                            setActionNotice(null);
                            setOneTimeInviteLink(null);
                            void resendInviteMutation
                              .mutateAsync(inv.id)
                              .then((res) => {
                                setActionNotice(
                                  res.delivery.delivered
                                    ? `Invitation resent to ${inv.email}.`
                                    : (res.delivery.reason ?? 'Invitation rotated.')
                                );
                                if (res.oneTimeInviteToken) {
                                  setOneTimeInviteLink(
                                    `${window.location.origin}/invitations/accept?token=${encodeURIComponent(res.oneTimeInviteToken)}`
                                  );
                                }
                              })
                              .catch((err) =>
                                setActionError(
                                  err instanceof Error ? err.message : 'Failed to resend invite.'
                                )
                              );
                          }}
                        >
                          Resend
                        </Button>
                        <Button
                          size="sm"
                          variant="destructive"
                          disabled={revokeInviteMutation.isPending}
                          onClick={() => {
                            setActionError(null);
                            setActionNotice(null);
                            void revokeInviteMutation
                              .mutateAsync(inv.id)
                              .then(() => setActionNotice(`Revoked invitation for ${inv.email}.`))
                              .catch((err) =>
                                setActionError(
                                  err instanceof Error ? err.message : 'Failed to revoke invite.'
                                )
                              );
                          }}
                        >
                          Revoke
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

      {/* Membership Audit Trail */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <History className="h-4 w-4 text-zinc-400" aria-hidden="true" />
            Membership Audit Trail
          </CardTitle>
          <CardDescription>Recent invitation and role-administration events</CardDescription>
        </CardHeader>
        <CardContent>
          {auditLogsQuery.isLoading ? (
            <LoadingState label="Loading audit trail..." />
          ) : auditLogs.length === 0 ? (
            <EmptyState
              title="No membership audit events"
              description="Invitation and role-change events will appear here."
            />
          ) : (
            <ul className="divide-y divide-zinc-800/70 text-xs">
              {auditLogs.slice(0, 15).map((evt) => (
                <li key={evt.id} className="flex items-center justify-between gap-2 py-2">
                  <div>
                    <span className="font-mono text-zinc-200">{evt.action}</span>
                    {evt.newRole ? (
                      <span className="ml-2 text-zinc-400">Role: {evt.newRole}</span>
                    ) : null}
                  </div>
                  <span className="text-[11px] text-zinc-500">{formatDateTime(evt.createdAt)}</span>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      {orgId && activeOrg ? (
        <>
          <OrganizationSecurityPolicySection organizationId={orgId} actorRole={activeOrg.role} />
          <NotificationSettingsSection organizationId={orgId} actorRole={activeOrg.role} />
        </>
      ) : null}
    </div>
  );
}
