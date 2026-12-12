import { compareSeverityRank } from '@vibeshield/database';
import {
  isTerminalScanLifecycleStatus,
  Severity,
  type PublicScanRecord,
  type SecurityGateOutcome,
  type SecurityGateReason,
  type SecurityGateReasonCode,
  type SecurityGateResult,
} from '@vibeshield/types';

/**
 * Evaluates the authoritative persisted scan record and its associated policy snapshot
 * into a deterministic CI security gate decision.
 *
 * Guarantees:
 * - Never treats incomplete or cancelled scans as PASSED.
 * - Clearly distinguishes scanner execution failures (ERROR) from policy/severity blocks (BLOCKED).
 * - Never false-passes when a required scanner failed or did not complete.
 */
export function evaluateSecurityGateForScan(
  scan: PublicScanRecord,
  now: Date = new Date()
): SecurityGateResult {
  const snapshot = scan.policySnapshot ?? null;
  const enforcementMode = snapshot?.enforcementMode ?? 'ENFORCED';
  const policyVersion = snapshot?.organizationPolicyVersion ?? null;
  const blockingSeverity = snapshot?.blockingSeverity ?? Severity.CRITICAL;
  const findingSummary = scan.findingSummary
    ? {
        totalFindings: scan.findingSummary.totalFindings,
        criticalCount: scan.findingSummary.criticalCount,
        highCount: scan.findingSummary.highCount,
        mediumCount: scan.findingSummary.mediumCount,
        lowCount: scan.findingSummary.lowCount,
        infoCount: scan.findingSummary.infoCount,
      }
    : null;

  const buildResult = (
    outcome: SecurityGateOutcome,
    allowedToProceed: boolean,
    reasons: SecurityGateReason[]
  ): SecurityGateResult => ({
    scanId: scan.id,
    organizationId: scan.organizationId,
    projectId: scan.projectId,
    scanStatus: scan.status,
    outcome,
    allowedToProceed,
    enforcementMode,
    policyVersion,
    blockingSeverity,
    reasonCodes: [...new Set(reasons.map((r) => r.code))],
    reasons,
    findingSummary,
    evaluatedAt: now.toISOString(),
  });

  if (!isTerminalScanLifecycleStatus(scan.status)) {
    return buildResult('ERROR', false, [
      {
        code: 'SCAN_INCOMPLETE',
        message: `Scan is not in a terminal state (current status: ${scan.status}).`,
      },
    ]);
  }

  if (scan.status === 'CANCELLED') {
    return buildResult('ERROR', false, [
      {
        code: 'SCAN_CANCELLED',
        message: 'Scan was cancelled before completion.',
      },
    ]);
  }

  if (scan.status === 'FAILED') {
    const reasons: SecurityGateReason[] = [
      {
        code: 'SCAN_EXECUTION_FAILED',
        message: scan.failureMessage ?? `Scan failed (${scan.failureCode ?? 'EXECUTION_FAILED'}).`,
      },
    ];
    if (snapshot) {
      for (const reqScanner of snapshot.requiredScanners) {
        const st = scan.scannerStages?.find((s) => s.scannerName === reqScanner);
        if (!st || st.status !== 'COMPLETED') {
          reasons.push({
            code: 'REQUIRED_SCANNER_FAILED',
            message: `Required scanner "${reqScanner}" did not complete successfully.`,
          });
        }
      }
    }
    return buildResult('ERROR', false, reasons);
  }

  // COMPLETED (or PREPARED) — verify required scanners completed
  const requiredScanners = snapshot?.requiredScanners ?? [];
  for (const reqScanner of requiredScanners) {
    const st = scan.scannerStages?.find((s) => s.scannerName === reqScanner);
    if (!st || st.status !== 'COMPLETED') {
      return buildResult('ERROR', false, [
        {
          code: 'REQUIRED_SCANNER_FAILED',
          message: `Required scanner "${reqScanner}" did not complete successfully.`,
        },
      ]);
    }
  }

  const gateReasons: SecurityGateReason[] = [];

  if (findingSummary && blockingSeverity) {
    const countsBySeverity: Record<Severity, number> = {
      [Severity.CRITICAL]: findingSummary.criticalCount,
      [Severity.HIGH]: findingSummary.highCount,
      [Severity.MEDIUM]: findingSummary.mediumCount,
      [Severity.LOW]: findingSummary.lowCount,
      [Severity.INFO]: findingSummary.infoCount,
    };
    const blockingFound = (
      [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW] as const
    ).filter((sev) => compareSeverityRank(sev, blockingSeverity) >= 0 && countsBySeverity[sev] > 0);

    if (blockingFound.length > 0) {
      gateReasons.push({
        code: 'BLOCKING_SEVERITY_EXCEEDED',
        message: `Detected findings at or above blocking severity ${blockingSeverity}: ${blockingFound
          .map((s) => `${s}=${countsBySeverity[s]}`)
          .join(', ')}.`,
      });
    }
  }

  if (snapshot && snapshot.violations.length > 0) {
    for (const v of snapshot.violations) {
      if (v.code === 'BLOCKING_SEVERITY_EXCEEDED') continue;
      const mappedCode: SecurityGateReasonCode =
        v.code === 'SEVERITY_THRESHOLD_EXCEEDED'
          ? 'SEVERITY_THRESHOLD_EXCEEDED'
          : 'POLICY_VIOLATION';
      gateReasons.push({
        code: mappedCode,
        message: v.message,
      });
    }
  }

  if (gateReasons.length > 0) {
    if (enforcementMode === 'WARNING') {
      return buildResult('WARNING', true, [
        ...gateReasons,
        {
          code: 'WARNING_MODE_ALLOWED',
          message: 'Policy is in WARNING mode; build is allowed with security warnings.',
        },
      ]);
    }
    return buildResult('BLOCKED', false, gateReasons);
  }

  return buildResult('PASSED', true, [
    {
      code: 'GATE_PASSED',
      message: 'All required security checks passed with no policy-blocking findings.',
    },
  ]);
}
