import { isValidBranchKey, isValidObjectId } from '@vibeshield/database';
import {
  FINDING_CATEGORIES,
  FINDING_STATUSES,
  isSafeScannerIdentifier,
  Severity,
} from '@vibeshield/types';
import { z } from '@vibeshield/env';

function objectIdParamSchema(label: string) {
  return z
    .string()
    .trim()
    .refine((value) => isValidObjectId(value), {
      message: `${label} must be a valid ObjectId`,
    });
}

export const findingProjectParamsSchema = z.object({
  projectId: objectIdParamSchema('Project ID'),
});

export const findingItemParamsSchema = z.object({
  projectId: objectIdParamSchema('Project ID'),
  findingId: objectIdParamSchema('Finding ID'),
});

export const findingScanParamsSchema = z.object({
  projectId: objectIdParamSchema('Project ID'),
  scanId: objectIdParamSchema('Scan ID'),
});

export const listFindingsQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).max(10_000).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    branch: z
      .string()
      .trim()
      .min(1)
      .max(255)
      .refine((value) => isValidBranchKey(value), {
        message: 'Branch filter is invalid or contains unsafe characters',
      })
      .optional(),
    status: z.enum(FINDING_STATUSES).optional(),
    severity: z.nativeEnum(Severity).optional(),
    category: z.enum(FINDING_CATEGORIES).optional(),
    scannerName: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .refine((value) => isSafeScannerIdentifier(value), {
        message: 'Scanner name must be 1-64 lowercase/safe identifier characters',
      })
      .optional(),
  })
  .strict();

export const listScanOccurrencesQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).max(10_000).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    severity: z.nativeEnum(Severity).optional(),
    category: z.enum(FINDING_CATEGORIES).optional(),
  })
  .strict();

export const updateFindingStatusBodySchema = z
  .object({
    status: z.enum(FINDING_STATUSES),
  })
  .strict();
