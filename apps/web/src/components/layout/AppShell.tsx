import * as React from 'react';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  FileText,
  FolderGit2,
  GitBranch,
  LayoutDashboard,
  LogOut,
  Menu,
  Settings,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { NotificationCenter } from '@/components/notifications/NotificationCenter';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Select } from '@/components/ui/select';
import { useOrganizationsQuery, useProjectsQuery } from '@/hooks/use-security-queries';
import { cn } from '@/lib/utils';
import { logoutSession } from '@/services/auth.service';
import { useAuthStore } from '@/stores/auth-store';

interface NavItem {
  label: string;
  to: string;
  icon: React.ComponentType<{ className?: string }>;
  end?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { label: 'Overview', to: '/', icon: LayoutDashboard, end: true },
  { label: 'Projects', to: '/projects', icon: FolderGit2 },
  { label: 'Scans', to: '/scans', icon: Activity },
  { label: 'Findings', to: '/findings', icon: ShieldAlert },
  { label: 'Reports', to: '/reports', icon: FileText },
  { label: 'Integrations', to: '/integrations', icon: GitBranch },
  { label: 'Settings', to: '/settings', icon: Settings },
];

function getBreadcrumbLabel(pathname: string): string[] {
  if (pathname === '/') return ['Overview'];
  const parts = pathname.split('/').filter(Boolean);
  return parts.map((part, idx) => {
    if (idx === 0) {
      return part.charAt(0).toUpperCase() + part.slice(1);
    }
    return part.length > 14 ? `${part.slice(0, 12)}…` : part;
  });
}

export function AppShell() {
  const location = useLocation();
  const [sidebarCollapsed, setSidebarCollapsed] = React.useState(false);
  const [mobileNavOpen, setMobileNavOpen] = React.useState(false);
  const [isLoggingOut, setIsLoggingOut] = React.useState(false);

  const user = useAuthStore((s) => s.user);
  const selectedOrganizationId = useAuthStore((s) => s.selectedOrganizationId);
  const selectedProjectId = useAuthStore((s) => s.selectedProjectId);
  const setSelectedOrganizationId = useAuthStore((s) => s.setSelectedOrganizationId);
  const setSelectedProjectId = useAuthStore((s) => s.setSelectedProjectId);
  const clearSession = useAuthStore((s) => s.clearSession);

  const orgsQuery = useOrganizationsQuery(Boolean(user));
  const organizations = orgsQuery.data ?? [];

  React.useEffect(() => {
    if (!selectedOrganizationId && organizations.length > 0) {
      setSelectedOrganizationId(organizations[0]!.id);
    }
  }, [organizations, selectedOrganizationId, setSelectedOrganizationId]);

  const activeOrg =
    organizations.find((org) => org.id === selectedOrganizationId) ?? organizations[0] ?? null;

  const projectsQuery = useProjectsQuery(activeOrg?.id ?? null, { limit: 50, archived: 'false' });
  const projects = projectsQuery.data?.projects ?? [];

  React.useEffect(() => {
    if (!selectedProjectId && projects.length > 0) {
      setSelectedProjectId(projects[0]!.id);
    }
  }, [projects, selectedProjectId, setSelectedProjectId]);

  React.useEffect(() => {
    setMobileNavOpen(false);
  }, [location.pathname]);

  React.useEffect(() => {
    if (!mobileNavOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMobileNavOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileNavOpen]);

  const handleLogout = async (): Promise<void> => {
    setIsLoggingOut(true);
    try {
      await logoutSession();
    } catch {
      // Clear local memory session regardless of network failure.
    } finally {
      clearSession();
      setIsLoggingOut(false);
    }
  };

  const breadcrumbs = getBreadcrumbLabel(location.pathname);

  const renderNavLinks = (collapsed: boolean) => (
    <nav aria-label="Primary navigation" className="flex flex-1 flex-col gap-1 px-2 py-3">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            title={collapsed ? item.label : undefined}
            className={({ isActive }) =>
              cn(
                'flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500',
                isActive
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/25'
                  : 'text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100 border border-transparent',
                collapsed && 'justify-center px-2'
              )
            }
          >
            <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
            {!collapsed ? <span>{item.label}</span> : null}
          </NavLink>
        );
      })}
    </nav>
  );

  return (
    <div className="flex min-h-screen bg-zinc-950 text-zinc-100">
      {/* Desktop Sidebar */}
      <aside
        className={cn(
          'hidden md:flex md:flex-col md:border-r md:border-zinc-800/90 md:bg-zinc-950 transition-[width] duration-150',
          sidebarCollapsed ? 'md:w-16' : 'md:w-60'
        )}
      >
        <div
          className={cn(
            'flex h-14 items-center border-b border-zinc-800/90 px-3',
            sidebarCollapsed ? 'justify-center' : 'justify-between'
          )}
        >
          {!sidebarCollapsed ? (
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              <span className="text-sm font-semibold tracking-tight text-zinc-100">VibeShield</span>
            </div>
          ) : (
            <ShieldCheck className="h-5 w-5 text-emerald-400" aria-label="VibeShield" />
          )}
          {!sidebarCollapsed ? (
            <Button
              variant="ghost"
              size="icon"
              aria-label="Collapse sidebar"
              aria-expanded={true}
              onClick={() => setSidebarCollapsed(true)}
              className="h-7 w-7 text-zinc-400"
            >
              <ChevronLeft className="h-4 w-4" aria-hidden="true" />
            </Button>
          ) : null}
        </div>

        {renderNavLinks(sidebarCollapsed)}

        {sidebarCollapsed ? (
          <div className="flex justify-center border-t border-zinc-800/80 p-2">
            <Button
              variant="ghost"
              size="icon"
              aria-label="Expand sidebar"
              onClick={() => setSidebarCollapsed(false)}
              className="h-8 w-8 text-zinc-400"
            >
              <ChevronRight className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
        ) : (
          <div className="border-t border-zinc-800/80 px-4 py-3 text-[11px] text-zinc-500">
            Security Engineering Console
          </div>
        )}
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileNavOpen ? (
        <div
          className="fixed inset-0 z-50 flex md:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
        >
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
          <div className="relative z-10 flex w-64 flex-col border-r border-zinc-800 bg-zinc-950">
            <div className="flex h-14 items-center justify-between border-b border-zinc-800 px-4">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
                <span className="text-sm font-semibold text-zinc-100">VibeShield</span>
              </div>
              <Button
                variant="ghost"
                size="icon"
                aria-label="Close navigation menu"
                onClick={() => setMobileNavOpen(false)}
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </Button>
            </div>
            {renderNavLinks(false)}
          </div>
        </div>
      ) : null}

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex min-h-14 flex-wrap items-center justify-between gap-3 border-b border-zinc-800/90 bg-zinc-950/95 px-4 py-2 backdrop-blur sm:px-6">
          <div className="flex items-center gap-3">
            <Button
              variant="ghost"
              size="icon"
              className="md:hidden"
              aria-label="Open navigation menu"
              onClick={() => setMobileNavOpen(true)}
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </Button>

            <nav aria-label="Breadcrumb" className="hidden items-center gap-1.5 text-xs sm:flex">
              <span className="text-zinc-500">VibeShield</span>
              {breadcrumbs.map((crumb, idx) => (
                <React.Fragment key={`${crumb}-${idx}`}>
                  <span className="text-zinc-600">/</span>
                  <span
                    className={cn(
                      idx === breadcrumbs.length - 1 ? 'font-medium text-zinc-200' : 'text-zinc-400'
                    )}
                  >
                    {crumb}
                  </span>
                </React.Fragment>
              ))}
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-2 sm:gap-3">
            {organizations.length > 0 ? (
              <div className="flex items-center gap-1.5">
                <label htmlFor="org-selector" className="sr-only">
                  Organization
                </label>
                <Select
                  id="org-selector"
                  aria-label="Organization"
                  value={activeOrg?.id ?? ''}
                  onChange={(e) => setSelectedOrganizationId(e.target.value || null)}
                  className="h-8 max-w-[170px] text-xs"
                >
                  {organizations.map((org) => (
                    <option key={org.id} value={org.id}>
                      {org.name}
                    </option>
                  ))}
                </Select>
              </div>
            ) : null}

            {projects.length > 0 ? (
              <div className="flex items-center gap-1.5">
                <label htmlFor="project-selector" className="sr-only">
                  Project
                </label>
                <Select
                  id="project-selector"
                  aria-label="Project"
                  value={selectedProjectId ?? ''}
                  onChange={(e) => setSelectedProjectId(e.target.value || null)}
                  className="h-8 max-w-[170px] text-xs"
                >
                  {projects.map((proj) => (
                    <option key={proj.id} value={proj.id}>
                      {proj.name}
                    </option>
                  ))}
                </Select>
              </div>
            ) : null}

            {activeOrg ? <Badge variant="neutral">{activeOrg.role}</Badge> : null}

            <NotificationCenter organizationId={activeOrg?.id ?? null} />

            {user ? (
              <div className="flex items-center gap-2 border-l border-zinc-800 pl-2 sm:pl-3">
                <div className="hidden text-right lg:block">
                  <div className="text-xs font-medium text-zinc-200">{user.displayName}</div>
                  <div className="text-[11px] text-zinc-400">{user.email}</div>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => void handleLogout()}
                  disabled={isLoggingOut}
                  aria-label="Sign out"
                  className="h-8 px-2 text-xs text-zinc-300"
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  <span className="hidden sm:inline">Sign out</span>
                </Button>
              </div>
            ) : null}
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
