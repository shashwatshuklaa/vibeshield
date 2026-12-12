import * as React from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from '@/components/layout/AppShell';
import { AppErrorBoundary, LoadingState } from '@/components/ui/state-panels';
import { AcceptInvitationPage } from '@/pages/AcceptInvitationPage';
import { FindingsPage } from '@/pages/FindingsPage';
import { GitHubCallbackPage } from '@/pages/GitHubCallbackPage';
import { IntegrationsPage } from '@/pages/IntegrationsPage';
import { LoginPage } from '@/pages/LoginPage';
import { OverviewPage } from '@/pages/OverviewPage';
import { ProjectCreatePage } from '@/pages/ProjectCreatePage';
import { ProjectDetailPage } from '@/pages/ProjectDetailPage';
import { ProjectsPage } from '@/pages/ProjectsPage';
import { ReportsPage } from '@/pages/ReportsPage';
import { ScanDetailPage } from '@/pages/ScanDetailPage';
import { ScansPage } from '@/pages/ScansPage';
import { SettingsPage } from '@/pages/SettingsPage';
import { fetchCurrentUser, refreshAuthToken } from '@/services/auth.service';
import { useAuthStore } from '@/stores/auth-store';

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
