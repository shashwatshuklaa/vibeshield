import { containsPlaintextSecretPattern, isValidObjectId } from '@vibeshield/database';
import {
  hasUnsafeUnicodeOrControl,
  SCAN_LIFECYCLE_STATUSES,
  SCAN_TRIGGER_SOURCES,
} from '@vibeshield/types';
import { z } from '@vibeshield/env';

/**
 * Validates a Git reference using the same rules enforced by the ScanModel validator:
 * - Length 1–255 characters.
 * - No unsafe Unicode or control characters (C0/C1, bidi overrides, zero-width invisibles, lone surrogates).
 * - No path-unsafe patterns (double dots, leading/trailing slash, .lock suffix, etc.).
 * - No embedded secrets.
 */
const UNSAFE_REF_CHARS_REGEX = /[\s~^:?*[\\]|\.\.|^\/|\/$|\.lock$/;

export function isValidGitRef(value: string): boolean {
  return (
    value.length >= 1 &&
    value.length <= 255 &&
    !hasUnsafeUnicodeOrControl(value) &&
    !UNSAFE_REF_CHARS_REGEX.test(value) &&
    !containsPlaintextSecretPattern(value)
  );
}

const SAFE_IDENTIFIER_REGEX = /^[A-Za-z0-9._-]{1,128}$/;

function objectIdParamSchema(label: string) {
  return z
    .string()
    .trim()
    .refine((value) => isValidObjectId(value), {
      message: `${label} must be a valid ObjectId`,
    });
}

function safeIdentifierSchema(label: string) {
  return z
    .string()
    .trim()
    .regex(
      SAFE_IDENTIFIER_REGEX,
      `${label} must be 1–128 characters: letters, digits, dots, underscores, hyphens`
    )
    .refine((value) => !containsPlaintextSecretPattern(value), {
      message: `${label} must not contain secret or token patterns`,
    })
    .nullable()
    .optional();
}

export const scanProjectParamsSchema = z.object({
  projectId: objectIdParamSchema('Project ID'),
});

export const scanItemParamsSchema = z.object({
  projectId: objectIdParamSchema('Project ID'),
  scanId: objectIdParamSchema('Scan ID'),
});

/**
 * Schema for `POST /api/v1/organizations/:organizationId/projects/:projectId/scans`.
 *
 * Strict mode rejects any client-supplied repository identifiers, installation IDs,
 * triggerSource, maxAttempts, createdByUserId, or organizationId — these are always
 * resolved from trusted database records or authenticated session context.
 */
export const createScanBodySchema = z
  .object({
    requestedRef: z
      .string()
      .trim()
      .min(1, 'Git reference must not be empty')
      .max(255, 'Git reference cannot exceed 255 characters')
      .refine(isValidGitRef, {
        message:
          'Git reference contains invalid characters or patterns (control characters, path traversal, embedded secrets)',
      }),
    idempotencyKey: safeIdentifierSchema('Idempotency key'),
    correlationId: safeIdentifierSchema('Correlation ID'),
  })
  .strict();

/**
 * Query schema for `GET /api/v1/organizations/:organizationId/projects/:projectId/scans`.
 */
export const listScansQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).max(10_000).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    status: z.enum(SCAN_LIFECYCLE_STATUSES).optional(),
    triggerSource: z.enum(SCAN_TRIGGER_SOURCES).optional(),
  })
  .strict();

/**
 * Schema for `POST /api/v1/organizations/:organizationId/projects/:projectId/scans/:scanId/cancel`.
 */
export const cancelScanBodySchema = z
  .object({
    reason: z
      .string()
      .trim()
      .max(300, 'Cancellation reason cannot exceed 300 characters')
      .nullable()
      .optional(),
  })
  .strict();
