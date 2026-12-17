import path from 'node:path';
import { DEFAULT_CONNECT_OPTIONS, isValidMongoUri } from '@vibeshield/database';
import { type BaseEnv, baseEnvSchema, validateEnv, z } from '@vibeshield/env';
import {
  DEFAULT_REDIS_OPTIONS,
  DEFAULT_WORKER_POLICY,
  isValidQueueName,
  isValidRedisUrl,
  isWorkerLockAlignedWithScanLease,
  QUEUE_KEY_PREFIX,
} from '@vibeshield/queue';

const MIN_INTERNAL_AUTH_SECRET_LENGTH = 32;

/**
 * Validates that an optional configured workspace parent directory is an absolute path without
 * NUL bytes and not filesystem root.
 */
export function isValidWorkspaceParentDir(rawDir: string): boolean {
  if (typeof rawDir !== 'string') {
    return false;
  }
  const trimmed = rawDir.trim();
  if (
    trimmed.length === 0 ||
    /[\0\r\n,]/.test(trimmed) ||
    !path.isAbsolute(trimmed) ||
    trimmed.split(/[\\/]+/).includes('..')
  ) {
    return false;
  }
  const resolved = path.resolve(trimmed);
  return resolved !== path.parse(resolved).root;
}

/**
 * Validates that a configured internal API base URL is a clean HTTP/HTTPS origin without
 * embedded credentials, query strings, fragments, whitespace, wildcards, or custom path prefixes.
 */
export function isValidInternalApiBaseUrl(rawUrl: string): boolean {
  if (
    typeof rawUrl !== 'string' ||
    rawUrl.length === 0 ||
    /\s/.test(rawUrl) ||
    rawUrl.includes('*')
  ) {
    return false;
  }

  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    if (parsed.username || parsed.password) {
      return false;
    }
    if (parsed.search || rawUrl.includes('?') || parsed.hash || rawUrl.includes('#')) {
      return false;
    }
    if (!parsed.hostname) {
      return false;
    }
    if (parsed.pathname !== '/' && parsed.pathname !== '') {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Normalizes a validated internal API base URL to its canonical `scheme://host[:port]` origin.
 */
export function normalizeInternalApiBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!isValidInternalApiBaseUrl(trimmed)) {
    throw new Error('Invalid INTERNAL_API_BASE_URL configuration.');
  }
  return new URL(trimmed).origin;
}

const PLACEHOLDER_SECRET_PREFIXES = ['replace_with_', 'changeme', 'example_'] as const;

function isPlaceholderSecret(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  return PLACEHOLDER_SECRET_PREFIXES.some((prefix) => normalized.startsWith(prefix));
}

/**
 * Validates that an internal HMAC secret meets minimum security length requirements.
 */
export function isValidInternalWorkerAuthSecret(secret: string): boolean {
  return (
    typeof secret === 'string' &&
    secret.length >= MIN_INTERNAL_AUTH_SECRET_LENGTH &&
    secret.trim().length >= MIN_INTERNAL_AUTH_SECRET_LENGTH
  );
}

export type ScannerExecutionMode = 'docker' | 'local';
export type SupportedScannerName = 'semgrep' | 'gitleaks' | 'trivy' | 'osv';

const SUPPORTED_SCANNER_NAMES: readonly SupportedScannerName[] = [
  'semgrep',
  'gitleaks',
  'trivy',
  'osv',
];

const DEFAULT_SCANNER_IMAGES: Record<SupportedScannerName, string> = {
  semgrep: 'returntocorp/semgrep:1.99.0',
  gitleaks: 'zricethezav/gitleaks:v8.21.2',
  trivy: 'aquasec/trivy:0.58.1',
  osv: 'ghcr.io/google/osv-scanner:v1.9.1',
};

const DOCKER_MEMORY_LIMIT_REGEX = /^[1-9][0-9]{0,5}[kmgKMG]$/;
const DOCKER_CPU_LIMIT_REGEX = /^(?:0\.[1-9]\d*|[1-9]\d*(?:\.\d+)?)$/;
const SAFE_DOCKER_IMAGE_REGEX = /^[a-z0-9][a-z0-9._/:@-]{1,254}$/i;
const SAFE_SEMGREP_CONFIG_REGEX = /^[a-zA-Z0-9._:/-]{1,200}$/;

/**
 * Validates that a container image reference is pinned to a specific version tag or immutable
 * `@sha256:` digest and never uses `:latest` or an untagged mutable reference.
 */
export function isPinnedContainerImageReference(image: string): boolean {
  if (typeof image !== 'string') {
    return false;
  }
  const trimmed = image.trim();
  if (!SAFE_DOCKER_IMAGE_REGEX.test(trimmed)) {
    return false;
  }
  const atIndex = trimmed.indexOf('@');
  if (atIndex !== -1) {
    const digest = trimmed.slice(atIndex + 1);
    return /^sha256:[a-f0-9]{64}$/.test(digest);
  }
  const lastSlash = trimmed.lastIndexOf('/');
  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon <= lastSlash) {
    return false;
  }
  const tag = trimmed.slice(lastColon + 1).toLowerCase();
  return tag.length > 0 && tag !== 'latest';
}

function parseEnabledScannersList(raw: string): SupportedScannerName[] {
  const parts = raw
    .split(',')
    .map((part) => part.trim().toLowerCase())
    .filter((part) => part.length > 0);
  const unique = Array.from(new Set(parts));
  return unique as SupportedScannerName[];
}

const workerEnvSchema = baseEnvSchema
  .pick({
    NODE_ENV: true,
    LOG_LEVEL: true,
  })
  .extend({
    LOG_LEVEL: baseEnvSchema.shape.LOG_LEVEL.or(z.literal('silent')).default('info'),
    MONGODB_URI: z
      .string({ required_error: 'MONGODB_URI is required for @vibeshield/security-worker.' })
      .trim()
      .min(1, 'MONGODB_URI is required for @vibeshield/security-worker.')
      .refine((value) => isValidMongoUri(value), {
        message: 'MONGODB_URI must be a valid mongodb:// or mongodb+srv:// connection URI.',
      }),
    MONGODB_CONNECT_TIMEOUT_MS: z.coerce
      .number()
      .int()
      .min(100)
      .max(60_000)
      .default(DEFAULT_CONNECT_OPTIONS.connectTimeoutMS ?? 10_000),
    REDIS_URL: z
      .string({ required_error: 'REDIS_URL is required for @vibeshield/security-worker.' })
      .trim()
      .min(1, 'REDIS_URL is required for @vibeshield/security-worker.')
      .refine((value) => isValidRedisUrl(value), {
        message: 'REDIS_URL must be a valid redis:// or rediss:// connection URL.',
      }),
    REDIS_CONNECT_TIMEOUT_MS: z.coerce
      .number()
      .int()
      .min(100)
      .max(60_000)
      .default(DEFAULT_REDIS_OPTIONS.connectTimeoutMs),
    REDIS_MAX_RECONNECT_ATTEMPTS: z.coerce
      .number()
      .int()
      .min(0)
      .max(100)
      .default(DEFAULT_REDIS_OPTIONS.maxReconnectAttempts),
    WORKER_CONCURRENCY: z.coerce
      .number()
      .int()
      .min(1)
      .max(50)
      .default(DEFAULT_WORKER_POLICY.concurrency),
    WORKER_LOCK_DURATION: z.coerce
      .number()
      .int()
      .min(5_000)
      .max(600_000)
      .default(DEFAULT_WORKER_POLICY.lockDuration),
    WORKER_STALLED_INTERVAL: z.coerce
      .number()
      .int()
      .min(5_000)
      .max(600_000)
      .default(DEFAULT_WORKER_POLICY.stalledInterval),
    WORKER_MAX_STALLED_COUNT: z.coerce
      .number()
      .int()
      .min(0)
      .max(10)
      .default(DEFAULT_WORKER_POLICY.maxStalledCount),
    WORKER_MAX_STARTED_ATTEMPTS: z.coerce
      .number()
      .int()
      .min(1)
      .max(20)
      .default(DEFAULT_WORKER_POLICY.maxStartedAttempts),
    WORKER_LEASE_DURATION_MS: z.coerce.number().int().min(5_000).max(600_000).default(60_000),
    WORKER_HEARTBEAT_INTERVAL_MS: z.coerce.number().int().min(500).max(180_000).optional(),
    WORKER_SHUTDOWN_GRACE_MS: z.coerce.number().int().min(500).max(120_000).default(10_000),
    QUEUE_PREFIX: z
      .string()
      .trim()
      .default(QUEUE_KEY_PREFIX)
      .refine((value) => isValidQueueName(value), {
        message:
          'QUEUE_PREFIX must be lowercase alphanumeric/dot/hyphen/underscore and must not contain colons.',
      }),
    WORKER_WORKSPACE_DIR: z
      .string()
      .trim()
      .refine(isValidWorkspaceParentDir, {
        message:
          'WORKER_WORKSPACE_DIR must be an absolute non-root directory path without NUL bytes, commas, or traversal segments.',
      })
      .transform((value) => path.resolve(value))
      .optional(),
    WORKER_WORKSPACE_HOST_DIR: z
      .string()
      .trim()
      .refine(isValidWorkspaceParentDir, {
        message:
          'WORKER_WORKSPACE_HOST_DIR must be an absolute non-root directory path without NUL bytes, commas, or traversal segments.',
      })
      .transform((value) => path.resolve(value))
      .optional(),
    INTERNAL_API_BASE_URL: z
      .string()
      .trim()
      .refine(isValidInternalApiBaseUrl, {
        message:
          'INTERNAL_API_BASE_URL must be an HTTP/HTTPS origin without credentials, query strings, fragments, or path prefixes.',
      })
      .transform((value) => new URL(value).origin)
      .optional(),
    INTERNAL_WORKER_AUTH_SECRET: z
      .string()
      .min(
        MIN_INTERNAL_AUTH_SECRET_LENGTH,
        `INTERNAL_WORKER_AUTH_SECRET must be at least ${MIN_INTERNAL_AUTH_SECRET_LENGTH} characters.`
      )
      .refine((secret) => secret.trim().length >= MIN_INTERNAL_AUTH_SECRET_LENGTH, {
        message: `INTERNAL_WORKER_AUTH_SECRET must contain at least ${MIN_INTERNAL_AUTH_SECRET_LENGTH} non-whitespace characters.`,
      })
      .optional(),
    // Optional scanner execution configuration
    SCANNER_EXECUTION_MODE: z.enum(['docker', 'local']).default('docker'),
    SCANNER_TIMEOUT_MS: z.coerce.number().int().min(1_000).max(1_800_000).default(180_000),
    SCANNER_MAX_OUTPUT_BYTES: z.coerce
      .number()
      .int()
      .min(65_536)
      .max(104_857_600)
      .default(16_777_216),
    SCANNER_CONTAINER_MEMORY: z
      .string()
      .trim()
      .regex(
        DOCKER_MEMORY_LIMIT_REGEX,
        'SCANNER_CONTAINER_MEMORY must be a valid Docker size (e.g. 1024m).'
      )
      .default('2048m'),
    SCANNER_CONTAINER_CPUS: z
      .string()
      .trim()
      .regex(
        DOCKER_CPU_LIMIT_REGEX,
        'SCANNER_CONTAINER_CPUS must be a positive decimal (e.g. 1.0).'
      )
      .default('1.0'),
    SCANNER_CONTAINER_PIDS_LIMIT: z.coerce.number().int().min(16).max(2048).default(128),
    SCANNER_SEMGREP_IMAGE: z
      .string()
      .trim()
      .refine(isPinnedContainerImageReference, {
        message:
          'SCANNER_SEMGREP_IMAGE must be a pinned container image reference (no :latest or untagged images).',
      })
      .default(DEFAULT_SCANNER_IMAGES.semgrep),
    SCANNER_GITLEAKS_IMAGE: z
      .string()
      .trim()
      .refine(isPinnedContainerImageReference, {
        message:
          'SCANNER_GITLEAKS_IMAGE must be a pinned container image reference (no :latest or untagged images).',
      })
      .default(DEFAULT_SCANNER_IMAGES.gitleaks),
    SCANNER_TRIVY_IMAGE: z
      .string()
      .trim()
      .refine(isPinnedContainerImageReference, {
        message:
          'SCANNER_TRIVY_IMAGE must be a pinned container image reference (no :latest or untagged images).',
      })
      .default(DEFAULT_SCANNER_IMAGES.trivy),
    SCANNER_OSV_IMAGE: z
      .string()
      .trim()
      .refine(isPinnedContainerImageReference, {
        message:
          'SCANNER_OSV_IMAGE must be a pinned container image reference (no :latest or untagged images).',
      })
      .default(DEFAULT_SCANNER_IMAGES.osv),
    SCANNER_SEMGREP_RULES_DIR: z
      .string()
      .trim()
      .refine(isValidWorkspaceParentDir, {
        message:
          'SCANNER_SEMGREP_RULES_DIR must be an absolute non-root directory or file path without NUL bytes.',
      })
      .transform((value) => path.resolve(value))
      .optional(),
    SCANNER_PROVISION_MANIFEST_PATH: z
      .string()
      .trim()
      .refine(isValidWorkspaceParentDir, {
        message:
          'SCANNER_PROVISION_MANIFEST_PATH must be an absolute non-root file path without NUL bytes.',
      })
      .transform((value) => path.resolve(value))
      .optional(),
    SCANNER_SEMGREP_RULESET: z
      .string()
      .trim()
      .regex(SAFE_SEMGREP_CONFIG_REGEX, 'SCANNER_SEMGREP_RULESET contains invalid characters.')
      .default('/semgrep-rules'),
    SCANNER_TRIVY_CACHE_DIR: z
      .string()
      .trim()
      .refine(isValidWorkspaceParentDir, {
        message:
          'SCANNER_TRIVY_CACHE_DIR must be an absolute non-root directory path without NUL bytes.',
      })
      .transform((value) => path.resolve(value))
      .optional(),
    SCANNER_OSV_LOCAL_DB_DIR: z
      .string()
      .trim()
      .refine(isValidWorkspaceParentDir, {
        message:
          'SCANNER_OSV_LOCAL_DB_DIR must be an absolute non-root directory path without NUL bytes.',
      })
      .transform((value) => path.resolve(value))
      .optional(),
    SCANNER_CACHE_DIR: z
      .string()
      .trim()
      .refine(isValidWorkspaceParentDir, {
        message:
          'SCANNER_CACHE_DIR must be an absolute non-root directory path without NUL bytes, commas, or traversal segments.',
      })
      .transform((value) => path.resolve(value))
      .optional(),
    SCANNER_CACHE_HOST_DIR: z
      .string()
      .trim()
      .refine(isValidWorkspaceParentDir, {
        message:
          'SCANNER_CACHE_HOST_DIR must be an absolute non-root directory path without NUL bytes, commas, or traversal segments.',
      })
      .transform((value) => path.resolve(value))
      .optional(),
    SCANNER_ENABLED_SCANNERS: z
      .string()
      .trim()
      .default('semgrep,gitleaks,trivy,osv')
      .refine(
        (raw) => {
          const parsed = parseEnabledScannersList(raw);
          return (
            parsed.length > 0 && parsed.every((name) => SUPPORTED_SCANNER_NAMES.includes(name))
          );
        },
        {
          message:
            'SCANNER_ENABLED_SCANNERS must be a non-empty comma-separated subset of semgrep,gitleaks,trivy,osv.',
        }
      ),
    // Optional sibling env vars accepted strictly for cross-secret collision checks and never retained on WorkerConfig.
    JWT_ACCESS_SECRET: z.string().optional(),
    GITHUB_CLIENT_SECRET: z.string().optional(),
    GITHUB_WEBHOOK_SECRET: z.string().optional(),
    GITHUB_WEBHOOK_SECRET_PREVIOUS: z.string().optional(),
    GITHUB_APP_PRIVATE_KEY: z.string().optional(),
  })
  .superRefine((env, ctx) => {
    if (
      !isWorkerLockAlignedWithScanLease({
        lockDurationMs: env.WORKER_LOCK_DURATION,
        scanLeaseDurationMs: env.WORKER_LEASE_DURATION_MS,
      })
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['WORKER_LOCK_DURATION'],
        message:
          'WORKER_LOCK_DURATION must be strictly greater than WORKER_LEASE_DURATION_MS to prevent premature BullMQ stalled-job re-delivery.',
      });
    }

    if (
      env.WORKER_HEARTBEAT_INTERVAL_MS !== undefined &&
      env.WORKER_HEARTBEAT_INTERVAL_MS >= env.WORKER_LEASE_DURATION_MS / 2
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['WORKER_HEARTBEAT_INTERVAL_MS'],
        message:
          'WORKER_HEARTBEAT_INTERVAL_MS must be strictly less than half of WORKER_LEASE_DURATION_MS.',
      });
    }

    const hasBaseUrl = env.INTERNAL_API_BASE_URL !== undefined;
    const hasAuthSecret = env.INTERNAL_WORKER_AUTH_SECRET !== undefined;

    if (hasBaseUrl && !hasAuthSecret) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['INTERNAL_WORKER_AUTH_SECRET'],
        message:
          'INTERNAL_WORKER_AUTH_SECRET is required when INTERNAL_API_BASE_URL is configured.',
      });
    }

    if (hasAuthSecret && !hasBaseUrl) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['INTERNAL_API_BASE_URL'],
        message:
          'INTERNAL_API_BASE_URL is required when INTERNAL_WORKER_AUTH_SECRET is configured.',
      });
    }

    if (env.WORKER_WORKSPACE_HOST_DIR !== undefined && env.WORKER_WORKSPACE_DIR === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['WORKER_WORKSPACE_HOST_DIR'],
        message: 'WORKER_WORKSPACE_DIR is required when WORKER_WORKSPACE_HOST_DIR is configured.',
      });
    }

    if (env.SCANNER_CACHE_HOST_DIR !== undefined && env.SCANNER_CACHE_DIR === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['SCANNER_CACHE_HOST_DIR'],
        message: 'SCANNER_CACHE_DIR is required when SCANNER_CACHE_HOST_DIR is configured.',
      });
    }

    if (env.INTERNAL_WORKER_AUTH_SECRET !== undefined) {
      if (env.NODE_ENV === 'production' && isPlaceholderSecret(env.INTERNAL_WORKER_AUTH_SECRET)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['INTERNAL_WORKER_AUTH_SECRET'],
          message:
            'INTERNAL_WORKER_AUTH_SECRET must not use an example placeholder value in production.',
        });
      }

      const forbiddenMatches = [
        env.JWT_ACCESS_SECRET,
        env.GITHUB_CLIENT_SECRET,
        env.GITHUB_WEBHOOK_SECRET,
        env.GITHUB_WEBHOOK_SECRET_PREVIOUS,
        env.GITHUB_APP_PRIVATE_KEY,
      ].filter((secret): secret is string => typeof secret === 'string' && secret.length > 0);

      if (forbiddenMatches.includes(env.INTERNAL_WORKER_AUTH_SECRET)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['INTERNAL_WORKER_AUTH_SECRET'],
          message:
            'INTERNAL_WORKER_AUTH_SECRET must be distinct from JWT_ACCESS_SECRET and GitHub secrets.',
        });
      }
    }
  });

export type WorkerEnvInput = z.infer<typeof workerEnvSchema>;

/**
 * Validated runtime configuration for the standalone security worker application.
 * Intentionally excludes HTTP ports and GitHub App private keys.
 */
export interface WorkerConfig {
  nodeEnv: BaseEnv['NODE_ENV'];
  logLevel: BaseEnv['LOG_LEVEL'] | 'silent';
  mongodbUri: string;
  mongodbConnectTimeoutMs: number;
  redisUrl: string;
  redisConnectTimeoutMs: number;
  redisMaxReconnectAttempts: number;
  concurrency: number;
  lockDuration: number;
  stalledInterval: number;
  maxStalledCount: number;
  maxStartedAttempts: number;
  leaseDurationMs: number;
  heartbeatIntervalMs: number;
  shutdownGraceMs: number;
  queuePrefix: string;
  workspaceParentDir?: string;
  workspaceHostParentDir?: string;
  internalApiBaseUrl?: string;
  readonly internalWorkerAuthSecret?: string;
  scannerExecutionMode?: ScannerExecutionMode;
  scannerTimeoutMs?: number;
  scannerMaxOutputBytes?: number;
  scannerContainerMemory?: string;
  scannerContainerCpus?: string;
  scannerContainerPidsLimit?: number;
  scannerImages?: Record<SupportedScannerName, string>;
  scannerSemgrepRulesDir?: string;
  scannerProvisionManifestPath?: string;
  scannerSemgrepRuleset?: string;
  scannerTrivyCacheDir?: string;
  scannerOsvLocalDbDir?: string;
  scannerCacheDir?: string;
  scannerCacheHostDir?: string;
  enabledScanners?: SupportedScannerName[];
}

/**
 * Parses and validates environment configuration required to boot the security worker runtime.
 * Never embeds credentials in thrown validation errors or exposes internal HMAC secrets during JSON serialization.
 */
export function loadWorkerConfig(
  rawEnv: Record<string, string | undefined> = process.env
): WorkerConfig {
  const parsed = validateEnv(workerEnvSchema, rawEnv);

  const config: WorkerConfig = {
    nodeEnv: parsed.NODE_ENV,
    logLevel: parsed.LOG_LEVEL,
    mongodbUri: parsed.MONGODB_URI,
    mongodbConnectTimeoutMs: parsed.MONGODB_CONNECT_TIMEOUT_MS,
    redisUrl: parsed.REDIS_URL,
    redisConnectTimeoutMs: parsed.REDIS_CONNECT_TIMEOUT_MS,
    redisMaxReconnectAttempts: parsed.REDIS_MAX_RECONNECT_ATTEMPTS,
    concurrency: parsed.WORKER_CONCURRENCY,
    lockDuration: parsed.WORKER_LOCK_DURATION,
    stalledInterval: parsed.WORKER_STALLED_INTERVAL,
    maxStalledCount: parsed.WORKER_MAX_STALLED_COUNT,
    maxStartedAttempts: parsed.WORKER_MAX_STARTED_ATTEMPTS,
    leaseDurationMs: parsed.WORKER_LEASE_DURATION_MS,
    heartbeatIntervalMs:
      parsed.WORKER_HEARTBEAT_INTERVAL_MS ??
      Math.max(1_000, Math.floor(parsed.WORKER_LEASE_DURATION_MS / 3)),
    shutdownGraceMs: parsed.WORKER_SHUTDOWN_GRACE_MS,
    queuePrefix: parsed.QUEUE_PREFIX,
    ...(parsed.WORKER_WORKSPACE_DIR !== undefined
      ? { workspaceParentDir: parsed.WORKER_WORKSPACE_DIR }
      : {}),
    ...(parsed.WORKER_WORKSPACE_HOST_DIR !== undefined
      ? { workspaceHostParentDir: parsed.WORKER_WORKSPACE_HOST_DIR }
      : {}),
    ...(parsed.INTERNAL_API_BASE_URL !== undefined
      ? { internalApiBaseUrl: parsed.INTERNAL_API_BASE_URL }
      : {}),
    scannerExecutionMode: parsed.SCANNER_EXECUTION_MODE,
    scannerTimeoutMs: parsed.SCANNER_TIMEOUT_MS,
    scannerMaxOutputBytes: parsed.SCANNER_MAX_OUTPUT_BYTES,
    scannerContainerMemory: parsed.SCANNER_CONTAINER_MEMORY,
    scannerContainerCpus: parsed.SCANNER_CONTAINER_CPUS,
    scannerContainerPidsLimit: parsed.SCANNER_CONTAINER_PIDS_LIMIT,
    scannerImages: {
      semgrep: parsed.SCANNER_SEMGREP_IMAGE,
      gitleaks: parsed.SCANNER_GITLEAKS_IMAGE,
      trivy: parsed.SCANNER_TRIVY_IMAGE,
      osv: parsed.SCANNER_OSV_IMAGE,
    },
    ...(parsed.SCANNER_SEMGREP_RULES_DIR !== undefined
      ? { scannerSemgrepRulesDir: parsed.SCANNER_SEMGREP_RULES_DIR }
      : {}),
    ...(parsed.SCANNER_PROVISION_MANIFEST_PATH !== undefined
      ? { scannerProvisionManifestPath: parsed.SCANNER_PROVISION_MANIFEST_PATH }
      : {}),
    scannerSemgrepRuleset: parsed.SCANNER_SEMGREP_RULESET,
    ...(parsed.SCANNER_TRIVY_CACHE_DIR !== undefined
      ? { scannerTrivyCacheDir: parsed.SCANNER_TRIVY_CACHE_DIR }
      : {}),
    ...(parsed.SCANNER_OSV_LOCAL_DB_DIR !== undefined
      ? { scannerOsvLocalDbDir: parsed.SCANNER_OSV_LOCAL_DB_DIR }
      : {}),
    ...(parsed.SCANNER_CACHE_DIR !== undefined
      ? { scannerCacheDir: parsed.SCANNER_CACHE_DIR }
      : {}),
    ...(parsed.SCANNER_CACHE_HOST_DIR !== undefined
      ? { scannerCacheHostDir: parsed.SCANNER_CACHE_HOST_DIR }
      : {}),
    enabledScanners: parseEnabledScannersList(parsed.SCANNER_ENABLED_SCANNERS),
  };

  if (parsed.INTERNAL_WORKER_AUTH_SECRET !== undefined) {
    Object.defineProperty(config, 'internalWorkerAuthSecret', {
      value: parsed.INTERNAL_WORKER_AUTH_SECRET,
      enumerable: false,
      writable: false,
      configurable: true,
    });
  }

  return config;
}
