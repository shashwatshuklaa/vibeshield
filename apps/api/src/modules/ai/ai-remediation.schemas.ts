import { z } from 'zod';
import { AI_CONFIDENCE_LEVELS } from '@vibeshield/database';

export const requestAiAnalysisBodySchema = z
  .object({
    additionalContext: z.string().trim().max(4000).optional(),
  })
  .strict()
  .optional()
  .default({});

export const requestRemediationSuggestionBodySchema = z
  .object({
    analysisId: z.string().trim().min(1).max(64).optional(),
    additionalContext: z.string().trim().max(4000).optional(),
  })
  .strict()
  .optional()
  .default({});

export const decideRemediationSuggestionBodySchema = z
  .object({
    decision: z.enum(['APPROVED', 'REJECTED']),
    patchVersion: z.number().int().min(1),
    note: z.string().trim().max(1000).optional(),
  })
  .strict();

export const applyRemediationPatchBodySchema = z
  .object({
    patchVersion: z.number().int().min(1),
    expectedBaseSha256: z
      .string()
      .trim()
      .regex(/^[a-f0-9]{64}$/i, 'expectedBaseSha256 must be a 64-char hex SHA-256')
      .optional(),
  })
  .strict();

export const createRemediationPrBodySchema = z
  .object({
    patchVersion: z.number().int().min(1),
    baseBranch: z.string().trim().min(1).max(200).optional(),
  })
  .strict();

export const aiAnalysisOutputSchema = z.object({
  plainLanguageExplanation: z.string().min(1).max(4000),
  whyItMatters: z.string().min(1).max(2000),
  impactAndAttackScenario: z.string().min(1).max(3000),
  rootCause: z.string().min(1).max(3000),
  affectedLocation: z.string().max(500).nullable(),
  recommendedSteps: z.array(z.string().min(1).max(1000)).max(15),
  validationSteps: z.array(z.string().min(1).max(1000)).max(15),
  confidence: z.enum(AI_CONFIDENCE_LEVELS),
  confidenceExplanation: z.string().min(1).max(1500),
  missingEvidence: z.array(z.string().min(1).max(500)).max(15),
  confirmedFacts: z.array(z.string().min(1).max(500)).max(15),
  aiHypotheses: z.array(z.string().min(1).max(500)).max(15),
  evidenceReferences: z.array(z.string().min(1).max(500)).max(20),
});

export const structuredPatchFileSchema = z.object({
  filePath: z.string().min(1).max(500),
  operation: z.literal('MODIFY'),
  expectedBaseSha256: z.string().max(64).nullable(),
  originalSnippet: z.string().max(8000),
  proposedSnippet: z.string().max(8000),
  unifiedDiff: z.string().min(1).max(16384),
  explanation: z.string().min(1).max(2000),
});

export const structuredPatchSchema = z.object({
  version: z.number().int().min(1),
  generatedAt: z.string().min(1).max(64),
  baseRef: z.string().max(200).nullable(),
  files: z.array(structuredPatchFileSchema).min(1).max(10),
});

export const aiSuggestionOutputSchema = z.object({
  title: z.string().min(1).max(300),
  explanation: z.string().min(1).max(4000),
  proposedChanges: z.string().max(8000).nullable(),
  structuredPatch: structuredPatchSchema.nullable().optional(),
  affectedFiles: z.array(z.string().min(1).max(500)).max(20),
  validationInstructions: z.array(z.string().min(1).max(1000)).max(15),
  evidenceReferences: z.array(z.string().min(1).max(500)).max(20),
  missingEvidence: z.array(z.string().min(1).max(500)).max(15),
  confidence: z.enum(AI_CONFIDENCE_LEVELS),
  confidenceExplanation: z.string().min(1).max(1500),
});
