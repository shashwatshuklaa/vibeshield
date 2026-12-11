import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useOrganizationsQuery } from '@/hooks/use-security-queries';
import { useAuthStore } from '@/stores/auth-store';

export function SettingsPage() {
  const user = useAuthStore((s) => s.user);
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const orgsQuery = useOrganizationsQuery();
  const activeOrg =
    (orgsQuery.data ?? []).find((o) => o.id === selectedOrganizationId) ??
    orgsQuery.data?.[0] ??
    null;

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Settings</h1>
        <p className="text-xs text-zinc-400">Account identity and organization access context</p>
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
          <CardHeader>
            <CardTitle>Active Organization</CardTitle>
            <CardDescription>Role-based access control context</CardDescription>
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

      <Card className="border-dashed border-zinc-800 bg-zinc-900/30">
        <CardHeader>
          <CardTitle>Team Members & Scanner Policies</CardTitle>
          <CardDescription>Planned module placeholder</CardDescription>
        </CardHeader>
        <CardContent className="text-xs text-zinc-400">
          Organization member management, role administration, and scanner policy controls will be
          surfaced here in an upcoming milestone.
        </CardContent>
      </Card>
    </div>
  );
}
