import { z } from 'zod';
import {
  POLICY_ENFORCEMENT_MODES,
  POLICY_FAILURE_HANDLING_MODES,
  POLICY_SCANNER_NAMES,
  SCAN_SCHEDULE_FREQUENCIES,
  SCAN_TRIGGER_SOURCES,
  Severity,
} from '@vibeshield/types';
import { isValidIanaTimeZone } from '@vibeshield/database';

const scannerBooleanMapSchema = z
  .object({
    semgrep: z.boolean(),
    gitleaks: z.boolean(),
    trivy: z.boolean(),
    osv: z.boolean(),
  })
  .strict();

const severityEnumSchema = z.nativeEnum(Severity);

const nullableThresholdSchema = z.number().int().min(0).max(10000).nullable();

export const updateOrganizationPolicySchema = z
  .object({
    scanners: z
      .object({
        enabled: scannerBooleanMapSchema,
        required: scannerBooleanMapSchema,
      })
      .strict()
      .refine(
        (val) => POLICY_SCANNER_NAMES.some((name) => val.enabled[name]),
        'At least one security scanner must remain enabled'
      )
      .refine(
        (val) => POLICY_SCANNER_NAMES.every((name) => !val.required[name] || val.enabled[name]),
        'A required scanner must also be enabled'
      ),
    severity: z
      .object({
        minimumAlertSeverity: severityEnumSchema,
        blockingSeverity: severityEnumSchema.nullable(),
        thresholds: z
          .object({
            CRITICAL: nullableThresholdSchema,
            HIGH: nullableThresholdSchema,
            MEDIUM: nullableThresholdSchema,
            LOW: nullableThresholdSchema,
          })
          .strict(),
      })
      .strict(),
    scan: z
      .object({
        allowedTriggerSources: z
          .array(z.enum(SCAN_TRIGGER_SOURCES))
          .min(1, 'At least one trigger source must be allowed')
          .max(4),
        defaultBranchOnly: z.boolean(),
        maxScansPerHour: z.number().int().min(1).max(1000).nullable(),
        maxConcurrentScans: z.number().int().min(1).max(100).nullable(),
        failureHandling: z.enum(POLICY_FAILURE_HANDLING_MODES),
        staleScanThresholdDays: z.number().int().min(1).max(365),
      })
      .strict(),
    enforcementMode: z.enum(POLICY_ENFORCEMENT_MODES),
    mandatoryRestrictions: z
      .object({
        lockScanners: z.boolean(),
        lockDefaultBranchOnly: z.boolean(),
        lockAllowedTriggerSources: z.boolean(),
        lockBlockingSeverity: z.boolean(),
        lockEnforcementMode: z.boolean(),
      })
      .strict(),
  })
  .strict();

export type UpdateOrganizationPolicyInput = z.infer<typeof updateOrganizationPolicySchema>;

export const updateProjectPolicyOverrideSchema = z
  .object({
    scanners: z
      .object({
        enabled: z
          .object({
            semgrep: z.boolean().optional(),
            gitleaks: z.boolean().optional(),
            trivy: z.boolean().optional(),
            osv: z.boolean().optional(),
          })
          .strict()
          .optional(),
      })
      .strict()
      .optional(),
    severity: z
      .object({
        minimumAlertSeverity: severityEnumSchema.optional(),
        blockingSeverity: severityEnumSchema.nullable().optional(),
      })
      .strict()
      .optional(),
    scan: z
      .object({
        defaultBranchOnly: z.boolean().optional(),
        maxScansPerHour: z.number().int().min(1).max(1000).nullable().optional(),
        maxConcurrentScans: z.number().int().min(1).max(100).nullable().optional(),
        staleScanThresholdDays: z.number().int().min(1).max(365).optional(),
      })
      .strict()
      .optional(),
    enforcementMode: z.enum(POLICY_ENFORCEMENT_MODES).optional(),
  })
  .strict();

export type UpdateProjectPolicyOverrideInput = z.infer<typeof updateProjectPolicyOverrideSchema>;

export const evaluatePolicySchema = z
  .object({
    projectId: z.string().trim().min(1).optional(),
    requestedRef: z.string().trim().min(1).max(255).optional(),
    triggerSource: z.enum(SCAN_TRIGGER_SOURCES).default('manual'),
  })
  .strict();

export type EvaluatePolicyInput = z.infer<typeof evaluatePolicySchema>;

export const updateProjectScheduleSchema = z
  .object({
    enabled: z.boolean(),
    frequency: z.enum(SCAN_SCHEDULE_FREQUENCIES),
    dayOfWeek: z.number().int().min(0).max(6).nullable().default(null),
    timeOfDay: z
      .string()
      .trim()
      .regex(/^([01]\d|2[0-3]):[0-5]\d$/, 'timeOfDay must be in HH:MM 24-hour format'),
    timezone: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .refine(isValidIanaTimeZone, 'Invalid IANA timezone identifier'),
    branch: z.string().trim().min(1).max(255).nullable().default(null),
  })
  .strict()
  .refine(
    (val) => val.frequency !== 'WEEKLY' || val.dayOfWeek !== null,
    'dayOfWeek (0-6) is required for WEEKLY schedules'
  );

export type UpdateProjectScheduleInput = z.infer<typeof updateProjectScheduleSchema>;
