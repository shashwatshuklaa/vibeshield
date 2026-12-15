import { useAuthStore } from '@/stores/auth-store';
import type { RefreshResponse } from '@/types/api';

const DEFAULT_API_BASE_URL = '/api/v1';

export function getApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL as string | undefined;
  if (typeof configured === 'string' && configured.trim().length > 0) {
    return configured.trim().replace(/\/+$/, '');
  }
  return DEFAULT_API_BASE_URL;
}

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

interface RawErrorPayload {
  error?: {
    code?: string;
    message?: string;
  };
  message?: string;
}

let inFlightRefresh: Promise<string | null> | null = null;

async function attemptSingleFlightRefresh(): Promise<string | null> {
  if (inFlightRefresh) {
    return await inFlightRefresh;
  }

  inFlightRefresh = (async () => {
    try {
      const response = await fetch(`${getApiBaseUrl()}/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
        },
      });
      if (!response.ok) {
        useAuthStore.getState().clearSession();
        return null;
      }
      const data = (await response.json()) as RefreshResponse;
      if (!data.accessToken) {
        useAuthStore.getState().clearSession();
        return null;
      }
      useAuthStore.getState().setAccessToken(data.accessToken);
      return data.accessToken;
    } catch {
      useAuthStore.getState().clearSession();
      return null;
    } finally {
      inFlightRefresh = null;
    }
  })();

  return await inFlightRefresh;
}

export interface ApiRequestOptions extends Omit<RequestInit, 'body'> {
  body?: unknown;
  skipAuth?: boolean;
  skipRefreshRetry?: boolean;
}

export async function apiFetchResponse(
  path: string,
  options: ApiRequestOptions = {}
): Promise<Response> {
  const {
    body,
    skipAuth = false,
    skipRefreshRetry = false,
    headers: customHeaders,
    ...init
  } = options;

  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const url = `${getApiBaseUrl()}${normalizedPath}`;

  const executeFetch = async (token: string | null): Promise<Response> => {
    const headers = new Headers(customHeaders);
    if (body !== undefined && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (!skipAuth && token) {
      headers.set('Authorization', `Bearer ${token}`);
    }

    return await fetch(url, {
      ...init,
      credentials: 'include',
      headers,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  };

  let response = await executeFetch(useAuthStore.getState().accessToken);

  if (response.status === 401 && !skipAuth && !skipRefreshRetry) {
    const refreshedToken = await attemptSingleFlightRefresh();
    if (refreshedToken) {
      response = await executeFetch(refreshedToken);
    }
  }

  return response;
}

export async function apiRequest<TResponse>(
  path: string,
  options: ApiRequestOptions = {}
): Promise<TResponse> {
  const response = await apiFetchResponse(path, options);

  if (!response.ok) {
    let errorCode = 'API_ERROR';
    let errorMessage = `Request failed with status ${response.status}`;

    try {
      const payload = (await response.json()) as RawErrorPayload;
      if (payload.error?.code) {
        errorCode = payload.error.code;
      }
      if (payload.error?.message) {
        errorMessage = payload.error.message;
      } else if (payload.message) {
        errorMessage = payload.message;
      }
    } catch {
      // Ignore non-JSON error bodies.
    }

    throw new ApiClientError(response.status, errorCode, errorMessage);
  }

  if (response.status === 204) {
    return undefined as TResponse;
  }

  return (await response.json()) as TResponse;
}
