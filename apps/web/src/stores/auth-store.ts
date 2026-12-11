import { create } from 'zustand';
import type { AuthUser } from '@/types/api';

export interface AuthState {
  user: AuthUser | null;
  /**
   * Access token is kept strictly in memory (never persisted to localStorage) to mitigate XSS
   * token exfiltration. Cross-reload sessions are restored via the HttpOnly refresh cookie.
   */
  accessToken: string | null;
  isBootstrapping: boolean;
  selectedOrganizationId: string | null;
  selectedProjectId: string | null;
  setSession: (user: AuthUser, accessToken: string) => void;
  setAccessToken: (accessToken: string) => void;
  setUser: (user: AuthUser | null) => void;
  setBootstrapping: (bootstrapping: boolean) => void;
  setSelectedOrganizationId: (organizationId: string | null) => void;
  setSelectedProjectId: (projectId: string | null) => void;
  clearSession: () => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  user: null,
  accessToken: null,
  isBootstrapping: true,
  selectedOrganizationId: null,
  selectedProjectId: null,

  setSession: (user, accessToken) =>
    set({
      user,
      accessToken,
      isBootstrapping: false,
    }),

  setAccessToken: (accessToken) => set({ accessToken }),

  setUser: (user) => set({ user }),

  setBootstrapping: (isBootstrapping) => set({ isBootstrapping }),

  setSelectedOrganizationId: (selectedOrganizationId) =>
    set((state) => ({
      selectedOrganizationId,
      selectedProjectId:
        state.selectedOrganizationId === selectedOrganizationId ? state.selectedProjectId : null,
    })),

  setSelectedProjectId: (selectedProjectId) => set({ selectedProjectId }),

  clearSession: () =>
    set({
      user: null,
      accessToken: null,
      isBootstrapping: false,
      selectedOrganizationId: null,
      selectedProjectId: null,
    }),
}));
