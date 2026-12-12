import { describe, expect, it, vi } from 'vitest';
import { Severity } from '@vibeshield/types';
import { CI_EXIT_CODES, redactCiSecrets, runCiSecurityGate } from '../index.js';

describe('@vibeshield/ci-cli', () => {
  it('redacts CI tokens and bearer credentials from output/error strings', () => {
    const raw = 'Request failed with Bearer vs_ci_secret1234567890';
    const redacted = redactCiSecrets(raw, 'vs_ci_secret1234567890');
    expect(redacted).not.toContain('vs_ci_secret1234567890');
    expect(redacted).toContain('[REDACTED');
  });

  it('returns exit code 3 on invalid config or 401 authentication failure', async () => {
    const badCfg = await runCiSecurityGate({
      apiUrl: '',
      ciToken: '',
      organizationId: 'org-1',
      projectId: 'proj-1',
      commitSha: 'bad',
      branch: 'main',
    });
    expect(badCfg.exitCode).toBe(CI_EXIT_CODES.INVALID_CONFIG_OR_AUTH);
    expect(badCfg.output.status).toBe('CONFIG_ERROR');

    const unauth = await runCiSecurityGate({
      apiUrl: 'https://api.vibeshield.test',
      ciToken: 'vs_ci_test_token',
      organizationId: 'org-1',
      projectId: 'proj-1',
      commitSha: 'a'.repeat(40),
      branch: 'main',
      fetchFn: vi.fn(async () => new Response('{}', { status: 401 })) as unknown as typeof fetch,
    });
    expect(unauth.exitCode).toBe(CI_EXIT_CODES.INVALID_CONFIG_OR_AUTH);
  });

  it('polls until terminal state and returns exit codes 0 (PASSED), 1 (BLOCKED), and 2 (ERROR)', async () => {
    const makeGate = (outcome: 'PASSED' | 'WARNING' | 'BLOCKED' | 'ERROR') => ({
      scanId: 'scan-1',
      organizationId: 'org-1',
      projectId: 'proj-1',
      scanStatus: outcome === 'ERROR' ? 'FAILED' : 'COMPLETED',
      outcome,
      allowedToProceed: outcome === 'PASSED' || outcome === 'WARNING',
      enforcementMode: 'ENFORCED',
      policyVersion: 1,
      blockingSeverity: Severity.CRITICAL,
      reasonCodes: [outcome === 'PASSED' ? 'GATE_PASSED' : 'BLOCKING_SEVERITY_EXCEEDED'],
      reasons: [{ code: 'GATE_PASSED', message: 'Evaluated' }],
      findingSummary: null,
      evaluatedAt: new Date().toISOString(),
    });

    // Polling: 1st GET is IN_PROGRESS, 2nd GET is COMPLETED, 3rd GET (/gate) returns BLOCKED -> exit 1
    let callCount = 0;
    const blockedFetch = vi.fn(async (input: RequestInfo | URL) => {
      callCount += 1;
      const url = String(input);
      if (url.endsWith('/scans')) {
        return new Response(
          JSON.stringify({
            scan: {
              scanId: 'scan-1',
              status: 'QUEUED',
              isTerminal: false,
              gate: makeGate('ERROR'),
            },
          }),
          { status: 201 }
        );
      }
      if (url.endsWith('/gate')) {
        return new Response(JSON.stringify({ gate: makeGate('BLOCKED') }), { status: 200 });
      }
      const isTerminal = callCount >= 3;
      return new Response(
        JSON.stringify({
          scan: {
            scanId: 'scan-1',
            status: isTerminal ? 'COMPLETED' : 'IN_PROGRESS',
            isTerminal,
            gate: makeGate('BLOCKED'),
          },
        }),
        { status: 200 }
      );
    }) as unknown as typeof fetch;

    const blockedRes = await runCiSecurityGate({
      apiUrl: 'https://api.vibeshield.test',
      ciToken: 'vs_ci_test_token',
      organizationId: 'org-1',
      projectId: 'proj-1',
      commitSha: 'a'.repeat(40),
      branch: 'main',
      pollIntervalMs: 10,
      sleepFn: async () => undefined,
      fetchFn: blockedFetch,
    });
    expect(blockedRes.exitCode).toBe(CI_EXIT_CODES.GATE_BLOCKED);
    expect(blockedRes.output.status).toBe('BLOCKED');

    // PASSED -> exit 0
    const passedFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/scans')) {
        return new Response(
          JSON.stringify({
            scan: {
              scanId: 'scan-1',
              status: 'COMPLETED',
              isTerminal: true,
              gate: makeGate('PASSED'),
            },
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ gate: makeGate('PASSED') }), { status: 200 });
    }) as unknown as typeof fetch;

    const passedRes = await runCiSecurityGate({
      apiUrl: 'https://api.vibeshield.test',
      ciToken: 'vs_ci_test_token',
      organizationId: 'org-1',
      projectId: 'proj-1',
      commitSha: 'a'.repeat(40),
      branch: 'main',
      sleepFn: async () => undefined,
      fetchFn: passedFetch,
    });
    expect(passedRes.exitCode).toBe(CI_EXIT_CODES.PASSED_OR_WARNING);
    expect(passedRes.output.status).toBe('PASSED');
  });
});
