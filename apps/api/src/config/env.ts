import { createPrivateKey } from 'node:crypto';
import { isIP } from 'node:net';
import {
  isValidMongoUri,
  normalizeSlug,
  redactGitHubSecrets,
  SLUG_REGEX,
} from '@vibeshield/database';
import {
  DEFAULT_QUEUE_POLICY,
  DEFAULT_REDIS_OPTIONS,
  isValidRedisUrl,
  type QueueRuntimeConfig,
} from '@vibeshield/queue';
import { baseEnvSchema, validateEnv, z } from '@vibeshield/env';
import type { AuthRuntimeConfig } from '../modules/auth/auth.types.js';

export interface GitHubRuntimeConfig {
  appId: number;
  appSlug: string;
  privateKeyPem: string;
  clientId: string;
  clientSecret: string;
  webhookSecret: string;
  previousWebhookSecret?: string;
  callbackUrl: string;
}

export interface AiRuntimeConfig {
  provider: 'openai' | 'anthropic' | 'gemini';
  apiKey: string;
  model: string;
  baseUrl?: string;
  requestTimeoutMs: number;
  maxContextChars: number;
}

export const DEFAULT_AI_REQUEST_TIMEOUT_MS = 20_000;
export const DEFAULT_AI_MAX_CONTEXT_CHARS = 12_000;

export interface InternalApiRuntimeConfig {
  enabled: true;
  host: string;
  port: number;
  workerAuthSecret: string;
  timestampToleranceMs: number;
  nonceTtlMs: number;
  maxArchiveBytes: number;
  githubRequestTimeoutMs: number;
  codeloadTimeoutMs: number;
  totalAcquisitionTimeoutMs: number;
}

export interface ScanDispatcherRuntimeConfig {
  enabled: true;
  pollIntervalMs: number;
  batchSize: number;
  claimWindowMs: number;
  retryBaseDelayMs: number;
  retryMaxDelayMs: number;
  backoffDelayMs: number;
}

export interface ScanReconcilerRuntimeConfig {
  enabled: true;
  pollIntervalMs: number;
  batchSize: number;
  missingJobMinAgeMs: number;
  jitterMaxMs: number;
}

export const DEFAULT_SCAN_DISPATCHER_POLL_INTERVAL_MS = 1_000;
export const DEFAULT_SCAN_DISPATCHER_BATCH_SIZE = 20;
export const DEFAULT_SCAN_DISPATCHER_CLAIM_WINDOW_MS = 30_000;
export const DEFAULT_SCAN_DISPATCHER_RETRY_BASE_DELAY_MS = 2_000;
export const DEFAULT_SCAN_DISPATCHER_RETRY_MAX_DELAY_MS = 60_000;

export const DEFAULT_SCAN_RECONCILER_POLL_INTERVAL_MS = 10_000;
export const DEFAULT_SCAN_RECONCILER_BATCH_SIZE = 20;
export const DEFAULT_SCAN_RECONCILER_MISSING_JOB_MIN_AGE_MS = 15_000;
export const DEFAULT_SCAN_RECONCILER_JITTER_MAX_MS = 500;

export const DEFAULT_INTERNAL_API_HOST = '127.0.0.1';
export const DEFAULT_INTERNAL_API_PORT = 4001;
export const DEFAULT_INTERNAL_AUTH_TIMESTAMP_TOLERANCE_MS = 30_000;
export const HARD_MAX_INTERNAL_ARCHIVE_BYTES = 100 * 1024 * 1024;
export const DEFAULT_INTERNAL_GITHUB_REQUEST_TIMEOUT_MS = 10_000;
export const DEFAULT_INTERNAL_CODELOAD_TIMEOUT_MS = 60_000;
export const DEFAULT_INTERNAL_ACQUISITION_TOTAL_TIMEOUT_MS = 120_000;

/**
 * Validates that an internal API bind host is strictly restricted to loopback (`127.0.0.0/8`, `localhost`,
 * `::1`) or non-link-local RFC1918 / IPv6 ULA private addresses. Rejects `0.0.0.0`, `::`, wildcards,
 * link-local metadata ranges (`169.254.0.0/16`), URLs, and public hostnames.
 */
export function isValidInternalBindHost(rawHost: string): boolean {
  if (typeof rawHost !== 'string') {
    return false;
  }
  const trimmed = rawHost.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed) || trimmed.includes('*')) {
    return false;
  }

  const normalized = trimmed.toLowerCase();
  if (normalized === 'localhost') {
    return true;
  }

  const ipVersion = isIP(normalized);
  if (ipVersion === 4) {
    const octets = normalized.split('.').map(Number);
    if (octets.length !== 4 || octets.some((octet) => !Number.isInteger(octet))) {
      return false;
    }
    const [a, b] = octets as [number, number, number, number];
    // Reject 0.0.0.0, 169.254.0.0/16 link-local, and all public IPv4 space
    if (a === 127) {
      return true;
    }
    if (a === 10) {
      return true;
    }
    if (a === 172 && b >= 16 && b <= 31) {
      return true;
    }
    if (a === 192 && b === 168) {
      return true;
    }
    return false;
  }

  if (ipVersion === 6) {
    if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1') {
      return true;
    }
    // Allow RFC 4193 IPv6 Unique Local Addresses (fc00::/7), reject :: wildcard, fe80:: link-local, and global space
    const firstHextet = normalized.split(':')[0] ?? '';
    return /^(fc|fd)[0-9a-f]{2}$/.test(firstHextet);
  }

  return false;
}

export const REQUIRED_GITHUB_ENV_KEYS = [
  'GITHUB_APP_ID',
  'GITHUB_APP_SLUG',
  'GITHUB_APP_PRIVATE_KEY',
  'GITHUB_CLIENT_ID',
  'GITHUB_CLIENT_SECRET',
  'GITHUB_WEBHOOK_SECRET',
  'GITHUB_CALLBACK_URL',
] as const;

export function isValidGitHubCallbackUrl(raw: string): boolean {
  if (typeof raw !== 'string' || raw.includes('*') || /\s/.test(raw)) {
    return false;
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Normalizes escaped newline sequences (`\n` and `\r\n`) in PEM private key configuration.
 */
export function normalizePemPrivateKey(raw: string): string {
  return raw.replace(/\r\n/g, '\n').replace(/\\n/g, '\n').trim();
}

/**
 * Validates that a PEM string represents a parseable RSA private key suitable for GitHub App JWT signing.
 */
export function isValidGitHubAppPrivateKey(raw: string): boolean {
  try {
    const normalized = normalizePemPrivateKey(raw);
    if (!normalized.includes('BEGIN') || !normalized.includes('PRIVATE KEY')) {
      return false;
    }
    const key = createPrivateKey({ key: normalized, format: 'pem' });
    return key.type === 'private' && key.asymmetricKeyType === 'rsa';
  } catch {
    return false;
  }
}

const DURATION_REGEX = /^[1-9]\d*[smhd]$/;

const DURATION_MULTIPLIERS_SECONDS: Record<string, number> = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86400,
};

/**
 * Parses a comma-separated list of HTTP(S) origins into normalized origin strings.
 */
export function parseCorsOrigins(raw: string): string[] {
  const parts = raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);

  if (parts.length === 0) {
    throw new Error('At least one valid origin is required');
  }

  return parts.map((entry) => {
    const parsed = new URL(entry);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('Origin must use http or https protocol');
    }
    return parsed.origin;
  });
}

function isValidCorsOriginList(raw: string): boolean {
  try {
    parseCorsOrigins(raw);
    return true;
  } catch {
    return false;
  }
}

/**
 * Parses a positive duration string (e.g., '15m', '7d') into seconds.
 */
export function parseDurationToSeconds(duration: string): number {
  const match = /^([1-9]\d*)([smhd])$/.exec(duration);
  if (!match) {
    throw new Error('Invalid duration format');
  }

  const amount = Number(match[1]);
  const unit = match[2];
  const multiplier = DURATION_MULTIPLIERS_SECONDS[unit];
  if (!multiplier) {
    throw new Error('Invalid duration unit');
  }

  return amount * multiplier;
}

/**
 * Extended environment schema specific to the API application.
 */
const baseApiEnvSchema = baseEnvSchema.extend({
  /**
   * Host address to bind the HTTP server to.
   * Defaults to '0.0.0.0' for container and network accessibility.
   */
  HOST: z.string().default('0.0.0.0'),

  /**
   * Base route prefix for versioned API endpoints.
   */
  API_PREFIX: z.string().default('/api/v1'),

  /**
   * Allowed frontend origin(s) (comma-separated HTTP/HTTPS URLs) for browser CSRF/Origin checks.
   */
  CORS_ORIGIN: z.string().min(1).default('http://localhost:5173').refine(isValidCorsOriginList, {
    message: 'Must be one or more valid HTTP/HTTPS origins (comma-separated)',
  }),

  /**
   * MongoDB connection URI for the API service.
   * Validated explicitly without exposing credentials in errors or logs.
   */
  MONGODB_URI: z.string().min(1).refine(isValidMongoUri, {
    message: 'Must be a valid MongoDB connection URI (mongodb:// or mongodb+srv://)',
  }),

  /**
   * Secret key for signing HS256 JWT access tokens.
   * Must be at least 32 characters with no hardcoded default.
   */
  JWT_ACCESS_SECRET: z.string().min(32),

  /**
   * Short-lived access token lifetime (e.g., '15m').
   */
  JWT_ACCESS_TTL: z
    .string()
    .regex(DURATION_REGEX, 'Must be a valid positive duration (e.g. 15m, 1h)')
    .default('15m'),

  /**
   * Expected JWT issuer claim (`iss`).
   */
  JWT_ISSUER: z.string().min(1).default('vibeshield-api'),

  /**
   * Expected JWT audience claim (`aud`).
   */
  JWT_AUDIENCE: z.string().min(1).default('vibeshield-clients'),

  /**
   * Refresh token and session lifetime (e.g., '7d').
   */
  AUTH_REFRESH_TOKEN_TTL: z
    .string()
    .regex(DURATION_REGEX, 'Must be a valid positive duration (e.g. 7d, 24h)')
    .default('7d'),

  /**
   * Optional GitHub App numeric identifier (required when GitHub integration is enabled).
   */
  GITHUB_APP_ID: z
    .string()
    .trim()
    .regex(/^[1-9]\d*$/, 'Must be a positive integer')
    .transform(Number)
    .refine((id) => Number.isSafeInteger(id) && id >= 1, {
      message: 'Must be a valid positive integer',
    })
    .optional(),

  /**
   * Optional GitHub App URL slug (required when GitHub integration is enabled).
   */
  GITHUB_APP_SLUG: z
    .string()
    .trim()
    .min(1, 'Must not be empty')
    .max(100, 'Cannot exceed 100 characters')
    .transform((value) => normalizeSlug(value))
    .refine((value) => SLUG_REGEX.test(value), {
      message: 'Must be a valid lowercase hyphenated slug',
    })
    .optional(),

  /**
   * Optional GitHub App RSA private key in PEM format (supports escaped `\n` newlines).
   */
  GITHUB_APP_PRIVATE_KEY: z
    .string()
    .min(1, 'Must not be empty')
    .transform(normalizePemPrivateKey)
    .refine(isValidGitHubAppPrivateKey, {
      message: 'Must be a valid RSA PEM private key',
    })
    .optional(),

  /**
   * Optional GitHub App OAuth Client ID (required when GitHub integration is enabled).
   */
  GITHUB_CLIENT_ID: z
    .string()
    .trim()
    .min(8)
    .max(128)
    .regex(/^[^\s]+$/, 'Must not contain whitespace')
    .optional(),

  /**
   * Optional GitHub App OAuth Client Secret (required when GitHub integration is enabled).
   */
  GITHUB_CLIENT_SECRET: z
    .string()
    .trim()
    .min(20)
    .max(256)
    .regex(/^[^\s]+$/, 'Must not contain whitespace')
    .optional(),

  /**
   * Optional primary GitHub webhook HMAC secret (required when GitHub integration is enabled).
   */
  GITHUB_WEBHOOK_SECRET: z.string().min(32).max(256).optional(),

  /**
   * Optional previous GitHub webhook HMAC secret for zero-downtime secret rotation.
   */
  GITHUB_WEBHOOK_SECRET_PREVIOUS: z.string().min(32).max(256).optional(),

  /**
   * Optional exact registered GitHub App OAuth callback URL (no wildcards, queries, or fragments).
   */
  GITHUB_CALLBACK_URL: z
    .string()
    .trim()
    .refine(isValidGitHubCallbackUrl, {
      message:
        'Must be a valid HTTP/HTTPS callback URL without wildcards, query parameters, or fragments',
    })
    .optional(),

  /**
   * Explicitly enables optional Redis & BullMQ queue integration in the API process.
   */
  QUEUE_ENABLED: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),

  /**
   * When true alongside QUEUE_ENABLED=true, API startup fails closed if Redis cannot be reached.
   */
  REDIS_REQUIRED: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),

  /**
   * Redis connection URI (redis:// or rediss://). Required when QUEUE_ENABLED=true.
   */
  REDIS_URL: z
    .string()
    .trim()
    .min(1)
    .refine(isValidRedisUrl, {
      message: 'Must be a valid Redis connection URI (redis:// or rediss://)',
    })
    .optional(),

  /**
   * TCP connection timeout in milliseconds for Redis connections (100-60000).
   */
  REDIS_CONNECT_TIMEOUT_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'Must be a positive integer timeout in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 100 && ms <= 60_000, {
      message: 'Must be between 100 and 60000 milliseconds',
    })
    .optional(),

  /**
   * Command timeout in milliseconds for non-blocking Queue producer Redis operations (100-60000).
   */
  REDIS_COMMAND_TIMEOUT_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'Must be a positive integer timeout in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 100 && ms <= 60_000, {
      message: 'Must be between 100 and 60000 milliseconds',
    })
    .optional(),

  /**
   * Default bounded BullMQ job attempts before moving a job to failed (1-20).
   */
  QUEUE_DEFAULT_ATTEMPTS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'Must be a positive integer attempt count')
    .transform(Number)
    .refine((attempts) => attempts >= 1 && attempts <= 20, {
      message: 'Must be between 1 and 20 attempts',
    })
    .optional(),

  /**
   * Base delay in milliseconds for exponential job retry backoff (100-60000).
   */
  QUEUE_BACKOFF_DELAY_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'Must be a positive integer backoff delay in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 100 && ms <= 60_000, {
      message: 'Must be between 100 and 60000 milliseconds',
    })
    .optional(),

  /**
   * Enables or disables the API-side scan outbox dispatcher when QUEUE_ENABLED=true.
   * Defaults to enabled whenever QUEUE_ENABLED=true unless explicitly set to 'false'.
   */
  SCAN_OUTBOX_DISPATCHER_ENABLED: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),

  /**
   * Polling interval in milliseconds for the scan outbox dispatcher (100-60000; default 1000).
   */
  SCAN_DISPATCHER_POLL_INTERVAL_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'SCAN_DISPATCHER_POLL_INTERVAL_MS must be an integer in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 100 && ms <= 60_000, {
      message: 'SCAN_DISPATCHER_POLL_INTERVAL_MS must be between 100 and 60000 milliseconds',
    })
    .optional(),

  /**
   * Maximum outbox records claimed per dispatcher poll cycle (1-100; default 20).
   */
  SCAN_DISPATCHER_BATCH_SIZE: z
    .string()
    .trim()
    .regex(/^\d+$/, 'SCAN_DISPATCHER_BATCH_SIZE must be a positive integer')
    .transform(Number)
    .refine((size) => size >= 1 && size <= 100, {
      message: 'SCAN_DISPATCHER_BATCH_SIZE must be between 1 and 100',
    })
    .optional(),

  /**
   * Outbox claim lease window in milliseconds during BullMQ enqueueing (1000-300000; default 30000).
   */
  SCAN_DISPATCHER_CLAIM_WINDOW_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'SCAN_DISPATCHER_CLAIM_WINDOW_MS must be an integer in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 1_000 && ms <= 300_000, {
      message: 'SCAN_DISPATCHER_CLAIM_WINDOW_MS must be between 1000 and 300000 milliseconds',
    })
    .optional(),

  /**
   * Base delay in milliseconds for outbox enqueue retry backoff (100-300000; default 2000).
   */
  SCAN_DISPATCHER_RETRY_BASE_DELAY_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'SCAN_DISPATCHER_RETRY_BASE_DELAY_MS must be an integer in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 100 && ms <= 300_000, {
      message: 'SCAN_DISPATCHER_RETRY_BASE_DELAY_MS must be between 100 and 300000 milliseconds',
    })
    .optional(),

  /**
   * Maximum capped delay in milliseconds for outbox enqueue retry backoff (1000-3600000; default 60000).
   */
  SCAN_DISPATCHER_RETRY_MAX_DELAY_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'SCAN_DISPATCHER_RETRY_MAX_DELAY_MS must be an integer in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 1_000 && ms <= 3_600_000, {
      message: 'SCAN_DISPATCHER_RETRY_MAX_DELAY_MS must be between 1000 and 3600000 milliseconds',
    })
    .optional(),

  /**
   * Enables or disables the API-side periodic scan recovery & reconciliation sweeper.
   * Defaults to enabled unless explicitly set to 'false'; when queue/Redis is unavailable,
   * MongoDB-only recovery passes still run while BullMQ missing-job checks are skipped.
   */
  SCAN_RECONCILER_ENABLED: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),

  /**
   * Polling interval in milliseconds for the scan recovery reconciler (1000-300000; default 10000).
   */
  SCAN_RECONCILER_POLL_INTERVAL_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'SCAN_RECONCILER_POLL_INTERVAL_MS must be an integer in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 1_000 && ms <= 300_000, {
      message: 'SCAN_RECONCILER_POLL_INTERVAL_MS must be between 1000 and 300000 milliseconds',
    })
    .optional(),

  /**
   * Maximum records processed per recovery pass in each reconciler cycle (1-100; default 20).
   */
  SCAN_RECONCILER_BATCH_SIZE: z
    .string()
    .trim()
    .regex(/^\d+$/, 'SCAN_RECONCILER_BATCH_SIZE must be a positive integer')
    .transform(Number)
    .refine((size) => size >= 1 && size <= 100, {
      message: 'SCAN_RECONCILER_BATCH_SIZE must be between 1 and 100',
    })
    .optional(),

  /**
   * Minimum age in milliseconds after `dispatchedAt` before missing/dead BullMQ jobs are re-armed
   * (1000-600000; default 15000).
   */
  SCAN_RECONCILER_MISSING_JOB_MIN_AGE_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'SCAN_RECONCILER_MISSING_JOB_MIN_AGE_MS must be an integer in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 1_000 && ms <= 600_000, {
      message:
        'SCAN_RECONCILER_MISSING_JOB_MIN_AGE_MS must be between 1000 and 600000 milliseconds',
    })
    .optional(),

  /**
   * Maximum positive jitter in milliseconds added to reconciler poll intervals (0-5000; default 500).
   */
  SCAN_RECONCILER_JITTER_MAX_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'SCAN_RECONCILER_JITTER_MAX_MS must be an integer in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 0 && ms <= 5_000, {
      message: 'SCAN_RECONCILER_JITTER_MAX_MS must be between 0 and 5000 milliseconds',
    })
    .optional(),

  /**
   * Explicitly enables the separate loopback/private internal worker listener.
   * Disabled unless set to `'true'`.
   */
  INTERNAL_API_ENABLED: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),

  /**
   * Bind address for the internal API listener. Restricted strictly to loopback or RFC1918/ULA
   * private addresses; defaults to `127.0.0.1`.
   */
  INTERNAL_API_HOST: z
    .string()
    .trim()
    .min(1, 'INTERNAL_API_HOST must not be empty')
    .refine(isValidInternalBindHost, {
      message:
        'INTERNAL_API_HOST must be localhost, loopback, or a private non-link-local IP address (never 0.0.0.0 or public hosts)',
    })
    .optional(),

  /**
   * TCP port for the separate internal worker listener (must differ from PORT; defaults to 4001).
   */
  INTERNAL_API_PORT: z
    .string()
    .trim()
    .regex(/^\d+$/, 'INTERNAL_API_PORT must be a positive integer port')
    .transform(Number)
    .refine((port) => port >= 1 && port <= 65535, {
      message: 'INTERNAL_API_PORT must be between 1 and 65535',
    })
    .optional(),

  /**
   * Dedicated HMAC-SHA256 shared secret for internal worker-to-API authentication.
   * Must be distinct from JWT_ACCESS_SECRET and all GitHub secrets.
   */
  INTERNAL_WORKER_AUTH_SECRET: z
    .string()
    .min(32, 'INTERNAL_WORKER_AUTH_SECRET must be at least 32 characters')
    .refine((secret) => secret.trim().length >= 32, {
      message: 'INTERNAL_WORKER_AUTH_SECRET must contain at least 32 non-whitespace characters',
    })
    .optional(),

  /**
   * Maximum allowed clock skew in milliseconds for signed internal worker requests (default 30000).
   */
  INTERNAL_AUTH_TIMESTAMP_TOLERANCE_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'Must be an integer clock-skew tolerance in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 1_000 && ms <= 300_000, {
      message: 'INTERNAL_AUTH_TIMESTAMP_TOLERANCE_MS must be between 1000 and 300000 milliseconds',
    })
    .optional(),

  /**
   * Maximum compressed repository archive size in bytes (1 MiB to hard cap 100 MiB / 104857600).
   */
  INTERNAL_ARCHIVE_MAX_BYTES: z
    .string()
    .trim()
    .regex(/^\d+$/, 'INTERNAL_ARCHIVE_MAX_BYTES must be a positive integer byte limit')
    .transform(Number)
    .refine((bytes) => bytes >= 1_048_576 && bytes <= HARD_MAX_INTERNAL_ARCHIVE_BYTES, {
      message: `INTERNAL_ARCHIVE_MAX_BYTES must be between 1048576 and ${HARD_MAX_INTERNAL_ARCHIVE_BYTES} bytes`,
    })
    .optional(),

  /**
   * Bounded timeout in milliseconds for GitHub REST metadata and tarball redirect calls (default 10000).
   */
  INTERNAL_GITHUB_REQUEST_TIMEOUT_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'INTERNAL_GITHUB_REQUEST_TIMEOUT_MS must be an integer timeout in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 1_000 && ms <= 60_000, {
      message: 'INTERNAL_GITHUB_REQUEST_TIMEOUT_MS must be between 1000 and 60000 milliseconds',
    })
    .optional(),

  /**
   * Bounded timeout in milliseconds for codeload archive response/transfer (default 60000).
   */
  INTERNAL_CODELOAD_TIMEOUT_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'INTERNAL_CODELOAD_TIMEOUT_MS must be an integer timeout in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 1_000 && ms <= 180_000, {
      message: 'INTERNAL_CODELOAD_TIMEOUT_MS must be between 1000 and 180000 milliseconds',
    })
    .optional(),

  /**
   * Bounded end-to-end acquisition proxy transfer timeout in milliseconds (default 120000).
   */
  INTERNAL_ACQUISITION_TOTAL_TIMEOUT_MS: z
    .string()
    .trim()
    .regex(
      /^\d+$/,
      'INTERNAL_ACQUISITION_TOTAL_TIMEOUT_MS must be an integer timeout in milliseconds'
    )
    .transform(Number)
    .refine((ms) => ms >= 5_000 && ms <= 300_000, {
      message: 'INTERNAL_ACQUISITION_TOTAL_TIMEOUT_MS must be between 5000 and 300000 milliseconds',
    })
    .optional(),

  AI_PROVIDER: z.enum(['openai', 'anthropic', 'gemini', 'disabled']).optional(),
  AI_API_KEY: z.string().trim().min(1).optional(),
  AI_MODEL: z.string().trim().min(1).max(128).optional(),
  AI_BASE_URL: z
    .string()
    .trim()
    .url()
    .refine((u) => u.startsWith('https://'), 'AI_BASE_URL must use HTTPS')
    .optional(),
  AI_REQUEST_TIMEOUT_MS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'AI_REQUEST_TIMEOUT_MS must be an integer timeout in milliseconds')
    .transform(Number)
    .refine((ms) => ms >= 1_000 && ms <= 60_000, {
      message: 'AI_REQUEST_TIMEOUT_MS must be between 1000 and 60000 milliseconds',
    })
    .optional(),
  AI_MAX_CONTEXT_CHARS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'AI_MAX_CONTEXT_CHARS must be an integer')
    .transform(Number)
    .refine((n) => n >= 1_000 && n <= 32_000, {
      message: 'AI_MAX_CONTEXT_CHARS must be between 1000 and 32000 characters',
    })
    .optional(),
});

const PLACEHOLDER_SECRET_PREFIXES = ['replace_with_', 'changeme', 'example_'] as const;

function isPlaceholderSecret(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  return PLACEHOLDER_SECRET_PREFIXES.some((prefix) => normalized.startsWith(prefix));
}

export const apiEnvSchema = baseApiEnvSchema.superRefine((env, ctx) => {
  if (env.NODE_ENV === 'production') {
    const prodSecrets: Array<
      [
        (
          | 'JWT_ACCESS_SECRET'
          | 'INTERNAL_WORKER_AUTH_SECRET'
          | 'GITHUB_CLIENT_SECRET'
          | 'GITHUB_WEBHOOK_SECRET'
          | 'GITHUB_WEBHOOK_SECRET_PREVIOUS'
        ),
        string | undefined,
      ]
    > = [
      ['JWT_ACCESS_SECRET', env.JWT_ACCESS_SECRET],
      ['INTERNAL_WORKER_AUTH_SECRET', env.INTERNAL_WORKER_AUTH_SECRET],
      ['GITHUB_CLIENT_SECRET', env.GITHUB_CLIENT_SECRET],
      ['GITHUB_WEBHOOK_SECRET', env.GITHUB_WEBHOOK_SECRET],
      ['GITHUB_WEBHOOK_SECRET_PREVIOUS', env.GITHUB_WEBHOOK_SECRET_PREVIOUS],
    ];
    for (const [key, val] of prodSecrets) {
      if (val !== undefined && isPlaceholderSecret(val)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [key],
          message: `${key} must not use an example placeholder value in production`,
        });
      }
    }
  }
  if (env.REDIS_REQUIRED && !env.QUEUE_ENABLED) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['QUEUE_ENABLED'],
      message: 'QUEUE_ENABLED must be true when REDIS_REQUIRED is true',
    });
  }

  if (env.QUEUE_ENABLED && env.REDIS_URL === undefined) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['REDIS_URL'],
      message: 'REDIS_URL is required when QUEUE_ENABLED is true',
    });
  }

  if (env.SCAN_OUTBOX_DISPATCHER_ENABLED && !env.QUEUE_ENABLED) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['QUEUE_ENABLED'],
      message: 'QUEUE_ENABLED must be true when SCAN_OUTBOX_DISPATCHER_ENABLED is true',
    });
  }

  const effectiveRetryBaseDelayMs =
    env.SCAN_DISPATCHER_RETRY_BASE_DELAY_MS ?? DEFAULT_SCAN_DISPATCHER_RETRY_BASE_DELAY_MS;
  const effectiveRetryMaxDelayMs =
    env.SCAN_DISPATCHER_RETRY_MAX_DELAY_MS ?? DEFAULT_SCAN_DISPATCHER_RETRY_MAX_DELAY_MS;
  if (effectiveRetryBaseDelayMs > effectiveRetryMaxDelayMs) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['SCAN_DISPATCHER_RETRY_MAX_DELAY_MS'],
      message:
        'SCAN_DISPATCHER_RETRY_MAX_DELAY_MS must be greater than or equal to SCAN_DISPATCHER_RETRY_BASE_DELAY_MS',
    });
  }

  if (env.INTERNAL_WORKER_AUTH_SECRET !== undefined) {
    const forbiddenMatches = [
      env.JWT_ACCESS_SECRET,
      env.GITHUB_CLIENT_SECRET,
      env.GITHUB_WEBHOOK_SECRET,
      env.GITHUB_WEBHOOK_SECRET_PREVIOUS,
    ].filter((secret): secret is string => typeof secret === 'string' && secret.length > 0);

    if (forbiddenMatches.includes(env.INTERNAL_WORKER_AUTH_SECRET)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['INTERNAL_WORKER_AUTH_SECRET'],
        message:
          'INTERNAL_WORKER_AUTH_SECRET must be distinct from JWT_ACCESS_SECRET and GitHub secrets',
      });
    }
  }

  if (env.INTERNAL_API_ENABLED) {
    if (env.INTERNAL_WORKER_AUTH_SECRET === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['INTERNAL_WORKER_AUTH_SECRET'],
        message: 'INTERNAL_WORKER_AUTH_SECRET is required when INTERNAL_API_ENABLED is true',
      });
    }

    const publicPort = env.PORT ?? 4000;
    const internalPort = env.INTERNAL_API_PORT ?? DEFAULT_INTERNAL_API_PORT;
    if (internalPort === publicPort) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['INTERNAL_API_PORT'],
        message: 'INTERNAL_API_PORT must be distinct from the public API PORT',
      });
    }

    if (!env.QUEUE_ENABLED) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['QUEUE_ENABLED'],
        message:
          'QUEUE_ENABLED must be true when INTERNAL_API_ENABLED is true (Redis replay protection is required)',
      });
    }

    if (env.REDIS_URL === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['REDIS_URL'],
        message: 'REDIS_URL is required when INTERNAL_API_ENABLED is true',
      });
    }
  }

  const hasAnyGitHubSetting =
    REQUIRED_GITHUB_ENV_KEYS.some((key) => env[key] !== undefined) ||
    env.GITHUB_WEBHOOK_SECRET_PREVIOUS !== undefined;

  if (!hasAnyGitHubSetting) {
    return;
  }

  for (const key of REQUIRED_GITHUB_ENV_KEYS) {
    if (env[key] === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: [key],
        message: 'Missing required GitHub integration environment variable',
      });
    }
  }

  if (env.NODE_ENV === 'production' && env.GITHUB_CALLBACK_URL !== undefined) {
    const parsed = new URL(env.GITHUB_CALLBACK_URL);
    if (parsed.protocol !== 'https:') {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['GITHUB_CALLBACK_URL'],
        message: 'GITHUB_CALLBACK_URL must use HTTPS in production',
      });
    }
  }
});

export type ApiEnv = z.infer<typeof apiEnvSchema>;

/**
 * Validates and retrieves the API environment configuration.
 * Must be invoked at application startup, not during module evaluation.
 */
export function getApiConfig(source?: Record<string, string | undefined>): ApiEnv {
  return validateEnv(apiEnvSchema, source);
}

/**
 * Builds runtime authentication configuration from validated API environment values.
 */
export function toAuthConfig(env: ApiEnv): AuthRuntimeConfig {
  return {
    jwtAccessSecret: env.JWT_ACCESS_SECRET,
    jwtAccessTtl: env.JWT_ACCESS_TTL,
    jwtAccessTtlSeconds: parseDurationToSeconds(env.JWT_ACCESS_TTL),
    jwtIssuer: env.JWT_ISSUER,
    jwtAudience: env.JWT_AUDIENCE,
    refreshTokenTtlSeconds: parseDurationToSeconds(env.AUTH_REFRESH_TOKEN_TTL),
    isProduction: env.NODE_ENV === 'production',
    cookiePath: `${env.API_PREFIX}/auth`,
    allowedOrigins: parseCorsOrigins(env.CORS_ORIGIN),
  };
}

/**
 * Extracts validated GitHub App runtime configuration, or returns `null` when
 * GitHub integration is intentionally left unconfigured.
 */
export function toGitHubConfig(env: ApiEnv): GitHubRuntimeConfig | null {
  if (
    env.GITHUB_APP_ID === undefined ||
    env.GITHUB_APP_SLUG === undefined ||
    env.GITHUB_APP_PRIVATE_KEY === undefined ||
    env.GITHUB_CLIENT_ID === undefined ||
    env.GITHUB_CLIENT_SECRET === undefined ||
    env.GITHUB_WEBHOOK_SECRET === undefined ||
    env.GITHUB_CALLBACK_URL === undefined
  ) {
    return null;
  }

  return {
    appId: env.GITHUB_APP_ID,
    appSlug: env.GITHUB_APP_SLUG,
    privateKeyPem: env.GITHUB_APP_PRIVATE_KEY,
    clientId: env.GITHUB_CLIENT_ID,
    clientSecret: env.GITHUB_CLIENT_SECRET,
    webhookSecret: env.GITHUB_WEBHOOK_SECRET,
    callbackUrl: env.GITHUB_CALLBACK_URL,
    ...(env.GITHUB_WEBHOOK_SECRET_PREVIOUS !== undefined
      ? { previousWebhookSecret: env.GITHUB_WEBHOOK_SECRET_PREVIOUS }
      : {}),
  };
}

/**
 * Extracts validated optional Redis & BullMQ queue runtime configuration, or returns `null` when
 * queue functionality is disabled (`QUEUE_ENABLED !== true`).
 */
export function toQueueConfig(env: ApiEnv): QueueRuntimeConfig | null {
  if (!env.QUEUE_ENABLED || !env.REDIS_URL) {
    return null;
  }

  return {
    enabled: true,
    required: env.REDIS_REQUIRED === true,
    redis: {
      url: env.REDIS_URL,
      connectTimeoutMs: env.REDIS_CONNECT_TIMEOUT_MS ?? DEFAULT_REDIS_OPTIONS.connectTimeoutMs,
      ...(env.REDIS_COMMAND_TIMEOUT_MS !== undefined
        ? { commandTimeoutMs: env.REDIS_COMMAND_TIMEOUT_MS }
        : {}),
    },
    defaultAttempts: env.QUEUE_DEFAULT_ATTEMPTS ?? DEFAULT_QUEUE_POLICY.attempts,
    backoffDelayMs: env.QUEUE_BACKOFF_DELAY_MS ?? DEFAULT_QUEUE_POLICY.backoff.delay ?? 1000,
  };
}

/**
 * Extracts validated scan outbox dispatcher configuration, or returns `null` when queue
 * functionality is disabled or `SCAN_OUTBOX_DISPATCHER_ENABLED` is explicitly `'false'`.
 */
export function toScanDispatcherConfig(env: ApiEnv): ScanDispatcherRuntimeConfig | null {
  if (!env.QUEUE_ENABLED || !env.REDIS_URL || env.SCAN_OUTBOX_DISPATCHER_ENABLED === false) {
    return null;
  }

  return {
    enabled: true,
    pollIntervalMs:
      env.SCAN_DISPATCHER_POLL_INTERVAL_MS ?? DEFAULT_SCAN_DISPATCHER_POLL_INTERVAL_MS,
    batchSize: env.SCAN_DISPATCHER_BATCH_SIZE ?? DEFAULT_SCAN_DISPATCHER_BATCH_SIZE,
    claimWindowMs: env.SCAN_DISPATCHER_CLAIM_WINDOW_MS ?? DEFAULT_SCAN_DISPATCHER_CLAIM_WINDOW_MS,
    retryBaseDelayMs:
      env.SCAN_DISPATCHER_RETRY_BASE_DELAY_MS ?? DEFAULT_SCAN_DISPATCHER_RETRY_BASE_DELAY_MS,
    retryMaxDelayMs:
      env.SCAN_DISPATCHER_RETRY_MAX_DELAY_MS ?? DEFAULT_SCAN_DISPATCHER_RETRY_MAX_DELAY_MS,
    backoffDelayMs: env.QUEUE_BACKOFF_DELAY_MS ?? DEFAULT_QUEUE_POLICY.backoff.delay ?? 1000,
  };
}

/**
 * Extracts validated scan recovery reconciler configuration, or returns `null` when
 * `SCAN_RECONCILER_ENABLED` is explicitly `'false'`.
 */
export function toScanReconcilerConfig(env: ApiEnv): ScanReconcilerRuntimeConfig | null {
  if (env.SCAN_RECONCILER_ENABLED === false) {
    return null;
  }

  return {
    enabled: true,
    pollIntervalMs:
      env.SCAN_RECONCILER_POLL_INTERVAL_MS ?? DEFAULT_SCAN_RECONCILER_POLL_INTERVAL_MS,
    batchSize: env.SCAN_RECONCILER_BATCH_SIZE ?? DEFAULT_SCAN_RECONCILER_BATCH_SIZE,
    missingJobMinAgeMs:
      env.SCAN_RECONCILER_MISSING_JOB_MIN_AGE_MS ?? DEFAULT_SCAN_RECONCILER_MISSING_JOB_MIN_AGE_MS,
    jitterMaxMs: env.SCAN_RECONCILER_JITTER_MAX_MS ?? DEFAULT_SCAN_RECONCILER_JITTER_MAX_MS,
  };
}

export function toAiConfig(env: Partial<ApiEnv>): AiRuntimeConfig | null {
  if (!env.AI_PROVIDER || env.AI_PROVIDER === 'disabled' || !env.AI_API_KEY) {
    return null;
  }

  const defaultModels: Record<'openai' | 'anthropic' | 'gemini', string> = {
    openai: 'gpt-4o-mini',
    anthropic: 'claude-3-5-sonnet-latest',
    gemini: 'gemini-2.0-flash',
  };

  return {
    provider: env.AI_PROVIDER,
    apiKey: env.AI_API_KEY,
    model: env.AI_MODEL ?? defaultModels[env.AI_PROVIDER],
    baseUrl: env.AI_BASE_URL,
    requestTimeoutMs: env.AI_REQUEST_TIMEOUT_MS ?? DEFAULT_AI_REQUEST_TIMEOUT_MS,
    maxContextChars: env.AI_MAX_CONTEXT_CHARS ?? DEFAULT_AI_MAX_CONTEXT_CHARS,
  };
}

/**
 * Extracts validated internal worker listener runtime configuration, or returns `null` when
 * `INTERNAL_API_ENABLED !== true`.
 */
export function toInternalApiConfig(env: ApiEnv): InternalApiRuntimeConfig | null {
  if (!env.INTERNAL_API_ENABLED || !env.INTERNAL_WORKER_AUTH_SECRET) {
    return null;
  }

  const timestampToleranceMs =
    env.INTERNAL_AUTH_TIMESTAMP_TOLERANCE_MS ?? DEFAULT_INTERNAL_AUTH_TIMESTAMP_TOLERANCE_MS;

  return {
    enabled: true,
    host: env.INTERNAL_API_HOST ?? DEFAULT_INTERNAL_API_HOST,
    port: env.INTERNAL_API_PORT ?? DEFAULT_INTERNAL_API_PORT,
    workerAuthSecret: env.INTERNAL_WORKER_AUTH_SECRET,
    timestampToleranceMs,
    nonceTtlMs: timestampToleranceMs * 2 + 5_000,
    maxArchiveBytes: env.INTERNAL_ARCHIVE_MAX_BYTES ?? HARD_MAX_INTERNAL_ARCHIVE_BYTES,
    githubRequestTimeoutMs:
      env.INTERNAL_GITHUB_REQUEST_TIMEOUT_MS ?? DEFAULT_INTERNAL_GITHUB_REQUEST_TIMEOUT_MS,
    codeloadTimeoutMs: env.INTERNAL_CODELOAD_TIMEOUT_MS ?? DEFAULT_INTERNAL_CODELOAD_TIMEOUT_MS,
    totalAcquisitionTimeoutMs:
      env.INTERNAL_ACQUISITION_TOTAL_TIMEOUT_MS ?? DEFAULT_INTERNAL_ACQUISITION_TOTAL_TIMEOUT_MS,
  };
}

/**
 * Redacts GitHub tokens, PEM private keys, Authorization credentials, and configured
 * GitHub API secret values from arbitrary strings.
 */
export function redactGitHubEnvSecrets(
  input: string,
  env?: Partial<
    Pick<
      ApiEnv,
      | 'GITHUB_APP_PRIVATE_KEY'
      | 'GITHUB_CLIENT_SECRET'
      | 'GITHUB_WEBHOOK_SECRET'
      | 'GITHUB_WEBHOOK_SECRET_PREVIOUS'
    >
  >
): string {
  return redactGitHubSecrets(
    input,
    env
      ? [
          env.GITHUB_APP_PRIVATE_KEY,
          env.GITHUB_CLIENT_SECRET,
          env.GITHUB_WEBHOOK_SECRET,
          env.GITHUB_WEBHOOK_SECRET_PREVIOUS,
        ]
      : []
  );
}

/**
 * Redacts internal worker shared auth secrets alongside GitHub and JWT secrets from arbitrary text.
 */
export function redactInternalEnvSecrets(
  input: string,
  env?: Partial<
    Pick<
      ApiEnv,
      | 'INTERNAL_WORKER_AUTH_SECRET'
      | 'JWT_ACCESS_SECRET'
      | 'GITHUB_APP_PRIVATE_KEY'
      | 'GITHUB_CLIENT_SECRET'
      | 'GITHUB_WEBHOOK_SECRET'
      | 'GITHUB_WEBHOOK_SECRET_PREVIOUS'
    >
  >
): string {
  return redactGitHubSecrets(
    input,
    env
      ? [
          env.INTERNAL_WORKER_AUTH_SECRET,
          env.JWT_ACCESS_SECRET,
          env.GITHUB_APP_PRIVATE_KEY,
          env.GITHUB_CLIENT_SECRET,
          env.GITHUB_WEBHOOK_SECRET,
          env.GITHUB_WEBHOOK_SECRET_PREVIOUS,
        ]
      : []
  );
}
