import { apiRequest } from '@/lib/api-client';
import type { AuthUser, LoginResponse, RefreshResponse } from '@/types/api';

export async function loginWithPassword(input: {
  email: string;
  password: string;
}): Promise<LoginResponse> {
  return await apiRequest<LoginResponse>('/auth/login', {
    method: 'POST',
    body: input,
    skipAuth: true,
    skipRefreshRetry: true,
  });
}

export async function registerAccount(input: {
  email: string;
  password: string;
  displayName: string;
}): Promise<{ user: AuthUser }> {
  return await apiRequest<{ user: AuthUser }>('/auth/register', {
    method: 'POST',
    body: input,
    skipAuth: true,
    skipRefreshRetry: true,
  });
}

export async function refreshAuthToken(): Promise<RefreshResponse> {
  return await apiRequest<RefreshResponse>('/auth/refresh', {
    method: 'POST',
    skipAuth: true,
    skipRefreshRetry: true,
  });
}

export async function fetchCurrentUser(): Promise<{ user: AuthUser }> {
  return await apiRequest<{ user: AuthUser }>('/auth/me', {
    method: 'GET',
    skipRefreshRetry: true,
  });
}

export async function logoutSession(): Promise<{ message: string }> {
  return await apiRequest<{ message: string }>('/auth/logout', {
    method: 'POST',
    skipRefreshRetry: true,
  });
}
