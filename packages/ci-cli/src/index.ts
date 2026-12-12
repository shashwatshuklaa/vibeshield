import type { CiScanStatusResponse, SecurityGateResult } from '@vibeshield/types';

export const CI_EXIT_CODES = {
  PASSED_OR_WARNING: 0,
  GATE_BLOCKED: 1,
  SCAN_OR_INTEGRATION_ERROR: 2,
  INVALID_CONFIG_OR_AUTH: 3,
} as const;

export interface RunCiGateOptions {
  apiUrl: string;
  ciToken: string;
  organizationId: string;
  projectId: string;
  commitSha: string;
  branch: string;
  pullRequestNumber?: number | null;
  workflowRunId?: string | null;
  pollIntervalMs?: number;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
  sleepFn?: (ms: number) => Promise<void>;
}

export interface CiCliExecutionResult {
  exitCode: number;
  output: {
    status: 'PASSED' | 'WARNING' | 'BLOCKED' | 'ERROR' | 'CONFIG_ERROR';
    scanId: string | null;
    gate: SecurityGateResult | null;
    error?: string;
  };
}

export function redactCiSecrets(text: string, ciToken?: string): string {
  let out = text.replace(/vs_ci_[A-Za-z0-9_-]{8,}/g, '[REDACTED_CI_TOKEN]');
  out = out.replace(/Bearer\s+[A-Za-z0-9._-]{8,}/gi, 'Bearer [REDACTED]');
  if (ciToken && ciToken.trim().length > 0) {
    out = out.split(ciToken.trim()).join('[REDACTED_CI_TOKEN]');
  }
  return out;
}

export function mapGateOutcomeToExitCode(gate: SecurityGateResult): number {
  if (gate.outcome === 'PASSED' || gate.outcome === 'WARNING') {
    return CI_EXIT_CODES.PASSED_OR_WARNING;
  }
  if (gate.outcome === 'BLOCKED') {
    return CI_EXIT_CODES.GATE_BLOCKED;
  }
  return CI_EXIT_CODES.SCAN_OR_INTEGRATION_ERROR;
}

export async function runCiSecurityGate(options: RunCiGateOptions): Promise<CiCliExecutionResult> {
  const apiUrl = options.apiUrl.trim().replace(/\/+$/, '');
  const ciToken = options.ciToken.trim();
  const orgId = options.organizationId.trim();
  const projectId = options.projectId.trim();
  const commitSha = options.commitSha.trim().toLowerCase();
  const branch = options.branch.trim();

  if (!apiUrl || !ciToken || !orgId || !projectId || !/^[a-f0-9]{40}$/.test(commitSha) || !branch) {
    return {
      exitCode: CI_EXIT_CODES.INVALID_CONFIG_OR_AUTH,
      output: {
        status: 'CONFIG_ERROR',
        scanId: null,
        gate: null,
        error:
          'Missing or invalid required CI configuration (apiUrl, ciToken, organizationId, projectId, 40-hex commitSha, branch).',
      },
    };
  }

  const fetchImpl = options.fetchFn ?? fetch;
  const sleepImpl =
    options.sleepFn ?? ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  const pollIntervalMs = Math.max(options.pollIntervalMs ?? 5_000, 10);
  const timeoutMs = Math.max(options.timeoutMs ?? 600_000, 50);

  const headers = {
    Authorization: `Bearer ${ciToken}`,
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };

  try {
    const triggerRes = await fetchImpl(
      `${apiUrl}/api/v1/ci/organizations/${orgId}/projects/${projectId}/scans`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          commitSha,
          branch,
          pullRequestNumber: options.pullRequestNumber ?? null,
          workflowRunId: options.workflowRunId ?? null,
          provider: 'GITHUB_ACTIONS',
        }),
      }
    );

    if (triggerRes.status === 401 || triggerRes.status === 403 || triggerRes.status === 400) {
      return {
        exitCode: CI_EXIT_CODES.INVALID_CONFIG_OR_AUTH,
        output: {
          status: 'CONFIG_ERROR',
          scanId: null,
          gate: null,
          error: `CI authentication or request rejected (HTTP ${triggerRes.status}).`,
        },
      };
    }

    if (!triggerRes.ok && triggerRes.status !== 422) {
      return {
        exitCode: CI_EXIT_CODES.SCAN_OR_INTEGRATION_ERROR,
        output: {
          status: 'ERROR',
          scanId: null,
          gate: null,
          error: `Failed to trigger CI scan (HTTP ${triggerRes.status}).`,
        },
      };
    }

    if (triggerRes.status === 422) {
      return {
        exitCode: CI_EXIT_CODES.GATE_BLOCKED,
        output: {
          status: 'BLOCKED',
          scanId: null,
          gate: null,
          error: 'CI scan rejected by organization security policy.',
        },
      };
    }

    const triggerBody = (await triggerRes.json()) as { scan: CiScanStatusResponse };
    let currentScan = triggerBody.scan;
    const deadline = Date.now() + timeoutMs;

    while (!currentScan.isTerminal) {
      if (Date.now() >= deadline) {
        return {
          exitCode: CI_EXIT_CODES.SCAN_OR_INTEGRATION_ERROR,
          output: {
            status: 'ERROR',
            scanId: currentScan.scanId,
            gate: currentScan.gate,
            error: 'Timed out waiting for VibeShield scan to reach a terminal state.',
          },
        };
      }
      await sleepImpl(pollIntervalMs);
      const statusRes = await fetchImpl(
        `${apiUrl}/api/v1/ci/organizations/${orgId}/projects/${projectId}/scans/${currentScan.scanId}`,
        { method: 'GET', headers }
      );
      if (statusRes.status === 401 || statusRes.status === 403) {
        return {
          exitCode: CI_EXIT_CODES.INVALID_CONFIG_OR_AUTH,
          output: {
            status: 'CONFIG_ERROR',
            scanId: currentScan.scanId,
            gate: null,
            error: `CI authentication failed during polling (HTTP ${statusRes.status}).`,
          },
        };
      }
      if (!statusRes.ok) {
        return {
          exitCode: CI_EXIT_CODES.SCAN_OR_INTEGRATION_ERROR,
          output: {
            status: 'ERROR',
            scanId: currentScan.scanId,
            gate: null,
            error: `Failed polling scan status (HTTP ${statusRes.status}).`,
          },
        };
      }
      const statusBody = (await statusRes.json()) as { scan: CiScanStatusResponse };
      currentScan = statusBody.scan;
    }

    const gateRes = await fetchImpl(
      `${apiUrl}/api/v1/ci/organizations/${orgId}/projects/${projectId}/scans/${currentScan.scanId}/gate`,
      { method: 'GET', headers }
    );
    if (!gateRes.ok) {
      return {
        exitCode: CI_EXIT_CODES.SCAN_OR_INTEGRATION_ERROR,
        output: {
          status: 'ERROR',
          scanId: currentScan.scanId,
          gate: null,
          error: `Failed retrieving security gate result (HTTP ${gateRes.status}).`,
        },
      };
    }

    const gateBody = (await gateRes.json()) as { gate: SecurityGateResult };
    const exitCode = mapGateOutcomeToExitCode(gateBody.gate);
    return {
      exitCode,
      output: {
        status: gateBody.gate.outcome,
        scanId: currentScan.scanId,
        gate: gateBody.gate,
      },
    };
  } catch (error) {
    const rawMsg = error instanceof Error ? error.message : String(error);
    return {
      exitCode: CI_EXIT_CODES.SCAN_OR_INTEGRATION_ERROR,
      output: {
        status: 'ERROR',
        scanId: null,
        gate: null,
        error: redactCiSecrets(rawMsg, ciToken),
      },
    };
  }
}
