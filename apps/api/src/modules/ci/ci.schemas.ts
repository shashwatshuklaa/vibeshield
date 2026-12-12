import { z } from 'zod';
import { CI_PROVIDER_TYPES } from '@vibeshield/types';
import { isValidGitRef } from '../scans/scan.schemas.js';

export const createCiTokenSchema = z
  .object({
    name: z.string().trim().min(2).max(100),
    expiresInDays: z.number().int().min(1).max(365).nullable().optional(),
  })
  .strict();

export type CreateCiTokenInput = z.infer<typeof createCiTokenSchema>;

export const triggerCiScanSchema = z
  .object({
    commitSha: z
      .string()
      .trim()
      .toLowerCase()
      .regex(/^[a-f0-9]{40}$/, 'commitSha must be a 40-character hexadecimal SHA-1 commit hash'),
    branch: z.string().trim().min(1).max(255).refine(isValidGitRef, 'Invalid branch name'),
    pullRequestNumber: z.number().int().min(1).max(1_000_000_000).nullable().optional(),
    workflowRunId: z.string().trim().min(1).max(128).nullable().optional(),
    provider: z.enum(CI_PROVIDER_TYPES).default('GITHUB_ACTIONS'),
  })
  .strict();

export type TriggerCiScanInput = z.infer<typeof triggerCiScanSchema>;
