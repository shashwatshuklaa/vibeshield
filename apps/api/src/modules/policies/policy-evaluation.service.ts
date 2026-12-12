import {
  POLICY_SCANNER_NAMES,
  Severity,
  type EffectiveSecurityPolicy,
  type PolicyEvaluationResult,
  type PolicyEvaluationStatus,
  type PolicyScannerName,
  type PolicyViolationRecord,
  type ScanFindingSummary,
  type ScannerStageSummary,
  type ScanPolicySnapshot,
  type ScanScheduleFrequency,
  type ScanTriggerSource,
} from '@vibeshield/types';
import { compareSeverityRank } from '@vibeshield/database';

export interface PreQueuePolicyContext {
  policy: EffectiveSecurityPolicy;
  triggerSource: ScanTriggerSource;
  requestedRef: string;
  defaultBranch: string | null;
  scansInLastHour: number;
  activeScanCount: number;
  now?: Date;
}

export function getEnabledScannersFromPolicy(policy: EffectiveSecurityPolicy): PolicyScannerName[] {
  return POLICY_SCANNER_NAMES.filter((name) => policy.scanners.enabled[name]);
}

export function getRequiredScannersFromPolicy(
  policy: EffectiveSecurityPolicy
): PolicyScannerName[] {
  return POLICY_SCANNER_NAMES.filter(
    (name) => policy.scanners.enabled[name] && policy.scanners.required[name]
  );
}

/**
 * Evaluates an effective security policy before a scan is queued (or when revalidating at worker start).
 */
export function evaluatePreQueuePolicy(context: PreQueuePolicyContext): PolicyEvaluationResult {
  const { policy } = context;
  const now = context.now ?? new Date();
  const violations: PolicyViolationRecord[] = [];

  const enabledScanners = getEnabledScannersFromPolicy(policy);
  if (enabledScanners.length === 0) {
    violations.push({
      code: 'NO_ENABLED_SCANNERS',
      message: 'At least one security scanner must be enabled by policy',
    });
  }

  if (!policy.scan.allowedTriggerSources.includes(context.triggerSource)) {
    violations.push({
      code: 'DISALLOWED_TRIGGER_SOURCE',
      message: `Trigger source "${context.triggerSource}" is disallowed by security policy`,
    });
  }

  if (
    policy.scan.defaultBranchOnly &&
    context.defaultBranch &&
    context.requestedRef.trim() !== context.defaultBranch.trim()
  ) {
    violations.push({
      code: 'DEFAULT_BRANCH_REQUIRED',
      message: `Security policy restricts scans to default branch "${context.defaultBranch}"`,
    });
  }

  if (
    policy.scan.maxScansPerHour !== null &&
    context.scansInLastHour >= policy.scan.maxScansPerHour
  ) {
    violations.push({
      code: 'SCAN_FREQUENCY_LIMIT_EXCEEDED',
      message: `Hourly scan limit (${policy.scan.maxScansPerHour}) reached`,
    });
  }

  if (
    policy.scan.maxConcurrentScans !== null &&
    context.activeScanCount >= policy.scan.maxConcurrentScans
  ) {
    violations.push({
      code: 'SCAN_CONCURRENCY_LIMIT_EXCEEDED',
      message: `Concurrent scan limit (${policy.scan.maxConcurrentScans}) reached`,
    });
  }

  let status: PolicyEvaluationStatus = 'COMPLIANT';
  let allowedToQueue = true;

  if (violations.length > 0) {
    if (policy.enforcementMode === 'ENFORCED') {
      status = 'VIOLATED';
      allowedToQueue = false;
    } else {
      status = 'WARNING';
      allowedToQueue = true;
    }
  }

  return {
    status,
    allowedToQueue,
    enforcementMode: policy.enforcementMode,
    organizationPolicyVersion: policy.organizationPolicyVersion,
    projectOverrideVersion: policy.projectOverrideVersion,
    violations,
    evaluatedAt: now.toISOString(),
  };
}

export function buildScanPolicySnapshot(
  policy: EffectiveSecurityPolicy,
  evaluation: PolicyEvaluationResult
): ScanPolicySnapshot {
  return {
    organizationPolicyVersion: policy.organizationPolicyVersion,
    projectOverrideVersion: policy.projectOverrideVersion,
    enforcementMode: policy.enforcementMode,
    enabledScanners: getEnabledScannersFromPolicy(policy),
    requiredScanners: getRequiredScannersFromPolicy(policy),
    blockingSeverity: policy.severity.blockingSeverity,
    minimumAlertSeverity: policy.severity.minimumAlertSeverity,
    failureHandling: policy.scan.failureHandling,
    evaluationStatus: evaluation.status,
    violations: evaluation.violations,
    evaluatedAt: evaluation.evaluatedAt,
  };
}

/**
 * Evaluates post-scan scanner stages and finding summary against the scan's effective policy.
 * Never reports COMPLIANT if any required scanner failed or was skipped/unavailable.
 */
export function evaluatePostScanPolicy(input: {
  policy: EffectiveSecurityPolicy;
  stages: readonly ScannerStageSummary[];
  findingSummary: ScanFindingSummary | null;
  now?: Date;
}): PolicyEvaluationResult {
  const { policy, stages, findingSummary } = input;
  const now = input.now ?? new Date();
  const violations: PolicyViolationRecord[] = [];
  const requiredScanners = getRequiredScannersFromPolicy(policy);

  for (const requiredScanner of requiredScanners) {
    const stage = stages.find((s) => s.scannerName === requiredScanner);
    if (!stage || stage.status !== 'COMPLETED') {
      violations.push({
        code: 'REQUIRED_SCANNER_FAILED',
        scannerName: requiredScanner,
        message: `Required scanner "${requiredScanner}" did not complete successfully`,
      });
    }
  }

  if (findingSummary) {
    const countsBySeverity: Record<Severity, number> = {
      [Severity.CRITICAL]: findingSummary.criticalCount,
      [Severity.HIGH]: findingSummary.highCount,
      [Severity.MEDIUM]: findingSummary.mediumCount,
      [Severity.LOW]: findingSummary.lowCount,
      [Severity.INFO]: findingSummary.infoCount,
    };

    if (policy.severity.blockingSeverity) {
      const blockingRank = policy.severity.blockingSeverity;
      const severitiesAtOrAbove = (
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW] as const
      ).filter((sev) => compareSeverityRank(sev, blockingRank) >= 0);

      for (const sev of severitiesAtOrAbove) {
        if (countsBySeverity[sev] > 0) {
          violations.push({
            code: 'BLOCKING_SEVERITY_EXCEEDED',
            severity: sev,
            message: `Found ${countsBySeverity[sev]} ${sev} finding(s), exceeding blocking severity ${blockingRank}`,
          });
          break;
        }
      }
    }

    const thresholdChecks: Array<[keyof typeof policy.severity.thresholds, Severity]> = [
      ['CRITICAL', Severity.CRITICAL],
      ['HIGH', Severity.HIGH],
      ['MEDIUM', Severity.MEDIUM],
      ['LOW', Severity.LOW],
    ];
    for (const [key, sev] of thresholdChecks) {
      const limit = policy.severity.thresholds[key];
      if (limit !== null && countsBySeverity[sev] > limit) {
        violations.push({
          code: 'SEVERITY_THRESHOLD_EXCEEDED',
          severity: sev,
          message: `Found ${countsBySeverity[sev]} ${sev} finding(s), exceeding threshold of ${limit}`,
        });
      }
    }
  }

  const hasRequiredFailure = violations.some((v) => v.code === 'REQUIRED_SCANNER_FAILED');
  let status: PolicyEvaluationStatus = 'COMPLIANT';
  if (violations.length > 0) {
    status = hasRequiredFailure || policy.enforcementMode === 'ENFORCED' ? 'VIOLATED' : 'WARNING';
  }

  return {
    status,
    allowedToQueue: status !== 'VIOLATED',
    enforcementMode: policy.enforcementMode,
    organizationPolicyVersion: policy.organizationPolicyVersion,
    projectOverrideVersion: policy.projectOverrideVersion,
    violations,
    evaluatedAt: now.toISOString(),
  };
}

function getTimeZoneDateParts(
  date: Date,
  timeZone: string
): { year: number; month: number; day: number; hour: number; minute: number; weekday: number } {
  const formatter = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    weekday: 'short',
    hour12: false,
  });
  const parts = formatter.formatToParts(date);
  const getNum = (type: string): number => {
    const val = parts.find((p) => p.type === type)?.value ?? '0';
    return Number.parseInt(val, 10);
  };
  const weekdayMap: Record<string, number> = {
    Sun: 0,
    Mon: 1,
    Tue: 2,
    Wed: 3,
    Thu: 4,
    Fri: 5,
    Sat: 6,
  };
  const weekdayStr = parts.find((p) => p.type === 'weekday')?.value ?? 'Sun';
  const rawHour = getNum('hour');
  return {
    year: getNum('year'),
    month: getNum('month'),
    day: getNum('day'),
    hour: rawHour === 24 ? 0 : rawHour,
    minute: getNum('minute'),
    weekday: weekdayMap[weekdayStr] ?? 0,
  };
}

/**
 * Computes the next UTC `Date` strictly after `fromDate` matching `timeOfDay` (HH:MM)
 * and `frequency` (`DAILY` or `WEEKLY` on `dayOfWeek`) in the given IANA `timezone`.
 * Uses minute-accurate timezone part inspection with bounded iteration (no external deps).
 */
export function computeNextScheduledRunAt(input: {
  frequency: ScanScheduleFrequency;
  dayOfWeek: number | null;
  timeOfDay: string;
  timezone: string;
  fromDate?: Date;
}): Date {
  const from = input.fromDate ?? new Date();
  const [targetHourStr, targetMinuteStr] = input.timeOfDay.split(':');
  const targetHour = Number.parseInt(targetHourStr ?? '0', 10);
  const targetMinute = Number.parseInt(targetMinuteStr ?? '0', 10);

  // Start checking from the next whole minute
  const startMs = Math.floor(from.getTime() / 60_000) * 60_000 + 60_000;
  // Step day-by-day at UTC approximation first or check up to 8 days of hours/minutes:
  // Searching candidate UTC instants for the target local HH:MM is fast:
  // Step by 15 minutes across at most 8 days (768 steps) to find matching hour, then fine-tune minute.
  const maxDays = input.frequency === 'WEEKLY' ? 8 : 2;
  const maxMinutes = maxDays * 24 * 60;

  for (let offsetMin = 0; offsetMin < maxMinutes; offsetMin += 15) {
    const candidate = new Date(startMs + offsetMin * 60_000);
    const parts = getTimeZoneDateParts(candidate, input.timezone);
    if (input.frequency === 'WEEKLY' && parts.weekday !== input.dayOfWeek) {
      continue;
    }
    const diffMin = targetHour * 60 + targetMinute - (parts.hour * 60 + parts.minute);
    if (Math.abs(diffMin) <= 15) {
      const exactCandidate = new Date(candidate.getTime() + diffMin * 60_000);
      if (exactCandidate.getTime() > from.getTime()) {
        const exactParts = getTimeZoneDateParts(exactCandidate, input.timezone);
        if (
          exactParts.hour === targetHour &&
          exactParts.minute === targetMinute &&
          (input.frequency !== 'WEEKLY' || exactParts.weekday === input.dayOfWeek)
        ) {
          return exactCandidate;
        }
      }
    }
  }

  // Fallback: 24h from now
  return new Date(from.getTime() + 24 * 60 * 60 * 1000);
}
