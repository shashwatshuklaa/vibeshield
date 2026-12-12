import { z } from 'zod';
import { POLICY_SCANNER_NAMES, REPORT_FORMATS, REPORT_TYPES, Severity } from '@vibeshield/types';

export const MAX_REPORT_WINDOW_DAYS = 365;

export const generateReportSchema = z
  .object({
    reportType: z.enum(REPORT_TYPES),
    format: z.enum(REPORT_FORMATS),
    fromDate: z.coerce.date().optional(),
    toDate: z.coerce.date().optional(),
    projectId: z.string().trim().min(1).max(64).optional(),
    scanId: z.string().trim().min(1).max(64).optional(),
    branch: z.string().trim().min(1).max(255).optional(),
    severity: z.nativeEnum(Severity).optional(),
    scanner: z.enum(POLICY_SCANNER_NAMES).optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.reportType === 'PROJECT_SECURITY' && !val.projectId) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['projectId'],
        message: 'projectId is required for PROJECT_SECURITY reports',
      });
    }
    if (val.reportType === 'SCAN_EXECUTION' && !val.scanId) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['scanId'],
        message: 'scanId is required for SCAN_EXECUTION reports',
      });
    }
    if (val.fromDate && val.toDate) {
      if (val.fromDate.getTime() > val.toDate.getTime()) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['fromDate'],
          message: 'fromDate must be before or equal to toDate',
        });
      }
      const diffDays = (val.toDate.getTime() - val.fromDate.getTime()) / (24 * 60 * 60 * 1000);
      if (diffDays > MAX_REPORT_WINDOW_DAYS) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['toDate'],
          message: `Date range cannot exceed ${MAX_REPORT_WINDOW_DAYS} days`,
        });
      }
    }
  });

export type GenerateReportInput = z.infer<typeof generateReportSchema>;

export const listReportHistoryQuerySchema = z.object({
  page: z.coerce.number().int().min(1).max(500).default(1),
  limit: z.coerce.number().int().min(1).max(50).default(20),
  reportType: z.enum(REPORT_TYPES).optional(),
});

export type ListReportHistoryQuery = z.infer<typeof listReportHistoryQuerySchema>;
