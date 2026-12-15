import * as React from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from '@/components/layout/AppShell';
import { AppErrorBoundary, LoadingState } from '@/components/ui/state-panels';
import { fetchCurrentUser, refreshAuthToken } from '@/services/auth.service';
import { useAuthStore } from '@/stores/auth-store';

const AcceptInvitationPage = React.lazy(() =>
  import('@/pages/AcceptInvitationPage').then((m) => ({ default: m.AcceptInvitationPage }))
);
const FindingsPage = React.lazy(() =>
  import('@/pages/FindingsPage').then((m) => ({ default: m.FindingsPage }))
);
const GitHubCallbackPage = React.lazy(() =>
  import('@/pages/GitHubCallbackPage').then((m) => ({ default: m.GitHubCallbackPage }))
);
const IntegrationsPage = React.lazy(() =>
  import('@/pages/IntegrationsPage').then((m) => ({ default: m.IntegrationsPage }))
);
const LoginPage = React.lazy(() =>
  import('@/pages/LoginPage').then((m) => ({ default: m.LoginPage }))
);
const OverviewPage = React.lazy(() =>
  import('@/pages/OverviewPage').then((m) => ({ default: m.OverviewPage }))
);
const ProjectCreatePage = React.lazy(() =>
  import('@/pages/ProjectCreatePage').then((m) => ({ default: m.ProjectCreatePage }))
);
const ProjectDetailPage = React.lazy(() =>
  import('@/pages/ProjectDetailPage').then((m) => ({ default: m.ProjectDetailPage }))
);
const ProjectsPage = React.lazy(() =>
  import('@/pages/ProjectsPage').then((m) => ({ default: m.ProjectsPage }))
);
const ReportsPage = React.lazy(() =>
  import('@/pages/ReportsPage').then((m) => ({ default: m.ReportsPage }))
);
const ScanDetailPage = React.lazy(() =>
  import('@/pages/ScanDetailPage').then((m) => ({ default: m.ScanDetailPage }))
);
const ScansPage = React.lazy(() =>
  import('@/pages/ScansPage').then((m) => ({ default: m.ScansPage }))
);
const SettingsPage = React.lazy(() =>
  import('@/pages/SettingsPage').then((m) => ({ default: m.SettingsPage }))
);

function createAppQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 15_000,
        retry: 1,
        refetchOnWindowFocus: false,
      },
    },
  });
}

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const user = useAuthStore((s) => s.user);
  const accessToken = useAuthStore((s) => s.accessToken);
  const isBootstrapping = useAuthStore((s) => s.isBootstrapping);

  if (isBootstrapping) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-zinc-950 p-6">
        <LoadingState label="Restoring secure session..." />
      </div>
    );
  }

  if (!user || !accessToken) {
    return <Navigate to="/login" replace />;
  }

  return <>{children}</>;
}

export function AppRoutes() {
  const user = useAuthStore((s) => s.user);
  const accessToken = useAuthStore((s) => s.accessToken);

  return (
    <React.Suspense
      fallback={
        <div className="flex min-h-[240px] items-center justify-center p-6">
          <LoadingState label="Loading view..." />
        </div>
      }
    >
      <Routes>
        <Route
          path="/login"
          element={user && accessToken ? <Navigate to="/" replace /> : <LoginPage />}
        />
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <AppShell />
            </ProtectedRoute>
          }
        >
          <Route index element={<OverviewPage />} />
          <Route path="projects" element={<ProjectsPage />} />
          <Route path="projects/new" element={<ProjectCreatePage />} />
          <Route path="projects/:projectId" element={<ProjectDetailPage />} />
          <Route path="scans" element={<ScansPage />} />
          <Route path="scans/:scanId" element={<ScanDetailPage />} />
          <Route path="findings" element={<FindingsPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="integrations" element={<IntegrationsPage />} />
          <Route path="integrations/github/callback" element={<GitHubCallbackPage />} />
          <Route path="invitations/accept" element={<AcceptInvitationPage />} />
          <Route path="settings" element={<SettingsPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </React.Suspense>
  );
}

export function App() {
  const [queryClient] = React.useState(createAppQueryClient);
  const setSession = useAuthStore((s) => s.setSession);
  const setAccessToken = useAuthStore((s) => s.setAccessToken);
  const clearSession = useAuthStore((s) => s.clearSession);

  React.useEffect(() => {
    let active = true;
    const bootstrapSession = async () => {
      try {
        const refreshed = await refreshAuthToken();
        if (!active) return;
        setAccessToken(refreshed.accessToken);
        const me = await fetchCurrentUser();
        if (!active) return;
        setSession(me.user, refreshed.accessToken);
      } catch {
        if (active) {
          clearSession();
        }
      }
    };
    void bootstrapSession();
    return () => {
      active = false;
    };
  }, [clearSession, setAccessToken, setSession]);

  return (
    <AppErrorBoundary>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </QueryClientProvider>
    </AppErrorBoundary>
  );
}
