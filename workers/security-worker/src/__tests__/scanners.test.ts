import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { FindingCategoryValue, Severity, type ScannerStageSummary } from '@vibeshield/types';
import {
  buildIsolatedDockerRunArgs,
  createScrubbedScannerEnv,
  createWorkerLogger,
  defaultScannerCommandExecutor,
  gitleaksAdapter,
  isPinnedContainerImageReference,
  osvAdapter,
  parseGitleaksReport,
  parseOsvReport,
  parseSemgrepReport,
  parseTrivyReport,
  runScannerPipeline,
  runScannerRuntimeDiagnostics,
  ScannerExecutionError,
  semgrepAdapter,
  trivyAdapter,
  verifyOsvOfflineDb,
  verifyProvisionedScannerImage,
  verifySemgrepLocalRules,
  verifyTrivyOfflineDb,
  type ScannerCommandExecutor,
  type WorkerConfig,
} from '../index.js';

const WORKSPACE_PATH = '/tmp/vibeshield-ws-test-123';

function makeConfig(overrides: Partial<WorkerConfig> = {}): WorkerConfig {
  return {
    nodeEnv: 'test',
    logLevel: 'silent',
    mongodbUri: 'mongodb://127.0.0.1:27017/vibeshield_test?replicaSet=rs0',
    mongodbConnectTimeoutMs: 5000,
    redisUrl: 'redis://127.0.0.1:6379/0',
    redisConnectTimeoutMs: 5000,
    redisMaxReconnectAttempts: 3,
    concurrency: 2,
    lockDuration: 75_000,
    stalledInterval: 30_000,
    maxStalledCount: 2,
    maxStartedAttempts: 5,
    leaseDurationMs: 60_000,
    heartbeatIntervalMs: 10_000,
    shutdownGraceMs: 10_000,
    queuePrefix: 'vibeshield',
    scannerExecutionMode: 'docker',
    scannerTimeoutMs: 30_000,
    scannerMaxOutputBytes: 1_048_576,
    scannerContainerMemory: '512m',
    scannerContainerCpus: '1.0',
    scannerContainerPidsLimit: 64,
    scannerImages: {
      semgrep: 'returntocorp/semgrep:1.99.0',
      gitleaks: 'zricethezav/gitleaks:v8.21.2',
      trivy: 'aquasec/trivy:0.58.1',
      osv: 'ghcr.io/google/osv-scanner:v1.9.1',
    },
    scannerSemgrepRulesDir: '/var/cache/vibeshield/semgrep-rules',
    scannerSemgrepRuleset: '/semgrep-rules',
    scannerTrivyCacheDir: '/var/cache/vibeshield/trivy',
    scannerOsvLocalDbDir: '/var/cache/vibeshield/osv',
    enabledScanners: ['semgrep', 'gitleaks', 'trivy', 'osv'],
    ...overrides,
  };
}

describe('Security Scanner Isolation & Adapters', () => {
  it('builds hardened networkless, read-only, non-root Docker execution arguments', () => {
    const args = buildIsolatedDockerRunArgs({
      image: 'aquasec/trivy:0.58.1',
      workspacePath: WORKSPACE_PATH,
      memory: '512m',
      cpus: '1.0',
      pidsLimit: 64,
      extraReadOnlyMounts: [{ source: '/var/cache/trivy', target: '/trivy-cache' }],
      containerArgs: ['fs', '--offline-scan', '/workspace'],
    });

    expect(args).toContain('--network=none');
    expect(args).toContain('--read-only');
    expect(args).toContain('--cap-drop=ALL');
    expect(args).toContain('--security-opt=no-new-privileges:true');
    expect(args.some((a) => /^--user=(?!0:0)\d+:\d+$/.test(a))).toBe(true);
    expect(args).toContain('--pids-limit=64');
    expect(args).toContain('--memory=512m');
    expect(args).toContain('--cpus=1.0');
    expect(args).toContain(`--mount=type=bind,src=${WORKSPACE_PATH},dst=/workspace,readonly`);
    expect(args).toContain('--mount=type=bind,src=/var/cache/trivy,dst=/trivy-cache,readonly');
    expect(args.join(' ')).not.toContain('docker.sock');
  });

  it('scrubs sensitive worker environment variables from scanner subprocesses', () => {
    const prevMongo = process.env.MONGODB_URI;
    const prevAuth = process.env.INTERNAL_WORKER_AUTH_SECRET;
    process.env.MONGODB_URI = 'mongodb://user:secret@host/db';
    process.env.INTERNAL_WORKER_AUTH_SECRET = 'super-secret-hmac-key-0123456789abcdef';

    try {
      const env = createScrubbedScannerEnv();
      expect(env.MONGODB_URI).toBeUndefined();
      expect(env.INTERNAL_WORKER_AUTH_SECRET).toBeUndefined();
      expect(env.HOME).toBe('/tmp');
    } finally {
      if (prevMongo === undefined) delete process.env.MONGODB_URI;
      else process.env.MONGODB_URI = prevMongo;
      if (prevAuth === undefined) delete process.env.INTERNAL_WORKER_AUTH_SECRET;
      else process.env.INTERNAL_WORKER_AUTH_SECRET = prevAuth;
    }
  });

  it('enforces subprocess timeouts, output caps, missing binaries, and abort signals in defaultScannerCommandExecutor', async () => {
    const cwd = os.tmpdir();

    // Missing executable -> SCANNER_BINARY_MISSING
    await expect(
      defaultScannerCommandExecutor({
        scannerName: 'semgrep',
        command: 'vibeshield-nonexistent-scanner-binary-xyz',
        args: [],
        cwd,
        timeoutMs: 2_000,
        maxOutputBytes: 65_536,
      })
    ).rejects.toMatchObject({
      name: 'ScannerExecutionError',
      code: 'SCANNER_BINARY_MISSING',
    });

    // Timeout -> timedOut: true
    const timeoutRes = await defaultScannerCommandExecutor({
      scannerName: 'semgrep',
      command: process.execPath,
      args: ['-e', 'setTimeout(() => {}, 10000)'],
      cwd,
      timeoutMs: 120,
      maxOutputBytes: 65_536,
    });
    expect(timeoutRes.timedOut).toBe(true);

    // Output size cap -> SCANNER_OUTPUT_TOO_LARGE
    await expect(
      defaultScannerCommandExecutor({
        scannerName: 'gitleaks',
        command: process.execPath,
        args: ['-e', 'process.stdout.write("A".repeat(4096))'],
        cwd,
        timeoutMs: 2_000,
        maxOutputBytes: 1024,
      })
    ).rejects.toMatchObject({
      name: 'ScannerExecutionError',
      code: 'SCANNER_OUTPUT_TOO_LARGE',
    });

    // AbortSignal -> aborted: true
    const ac = new AbortController();
    setTimeout(() => ac.abort('cancelled'), 50);
    const abortRes = await defaultScannerCommandExecutor({
      scannerName: 'trivy',
      command: process.execPath,
      args: ['-e', 'setTimeout(() => {}, 10000)'],
      cwd,
      timeoutMs: 5_000,
      maxOutputBytes: 65_536,
      signal: ac.signal,
    });
    expect(abortRes.aborted).toBe(true);
  });

  it('parses Semgrep JSON deterministically and drops traversal paths', () => {
    const report = JSON.stringify({
      version: '1.99.0',
      results: [
        {
          check_id: 'javascript.express.security.audit.sqli',
          path: '/workspace/src/db/query.ts',
          start: { line: 12, col: 5 },
          end: { line: 12, col: 42 },
          extra: {
            message: 'SQL query constructed from req.body',
            severity: 'ERROR',
            lines: 'db.query("SELECT * FROM users WHERE id = " + req.body.id)',
            metadata: {
              confidence: 'HIGH',
              cwe: ['CWE-89: SQL Injection'],
              references: [
                'https://owasp.org/www-community/attacks/SQL_Injection',
                'http://insecure.local',
              ],
            },
          },
        },
        {
          check_id: 'traversal-attempt',
          path: '../../etc/passwd',
          start: { line: 1, col: 1 },
          end: { line: 1, col: 5 },
          extra: { message: 'Should be dropped', severity: 'WARNING' },
        },
      ],
    });

    const parsed = parseSemgrepReport(report, WORKSPACE_PATH);
    expect(parsed.scannerVersion).toBe('1.99.0');
    expect(parsed.findings).toHaveLength(1);
    const finding = parsed.findings[0]!;
    expect(finding.scannerName).toBe('semgrep');
    expect(finding.category).toBe(FindingCategoryValue.SAST);
    expect(finding.severity).toBe(Severity.HIGH);
    expect(finding.location.filePath).toBe('src/db/query.ts');
    expect(finding.cweIds).toEqual(['CWE-89']);
    expect(finding.references).toEqual(['https://owasp.org/www-community/attacks/SQL_Injection']);
    expect(finding.fingerprint).toMatch(/^[a-f0-9]{64}$/);
  });

  it('parses Gitleaks JSON and redacts raw secret excerpts with matching SHA-256 digests', () => {
    const rawToken = 'ghp_1234567890abcdef1234567890abcdef1234';
    const report = JSON.stringify([
      {
        RuleID: 'github-pat',
        Description: 'GitHub Personal Access Token',
        File: path.join(WORKSPACE_PATH, 'src/config.ts'),
        StartLine: 4,
        EndLine: 4,
        StartColumn: 15,
        EndColumn: 55,
        Match: `GITHUB_TOKEN=${rawToken}`,
        Secret: rawToken,
        Fingerprint: 'src/config.ts:github-pat:4',
      },
    ]);

    const parsed = parseGitleaksReport(report, WORKSPACE_PATH, '8.21.2');
    expect(parsed.findings).toHaveLength(1);
    const finding = parsed.findings[0]!;
    expect(finding.category).toBe(FindingCategoryValue.SECRET);
    expect(finding.severity).toBe(Severity.CRITICAL);
    expect(finding.evidence?.redactedExcerpt).toBeDefined();
    expect(finding.evidence?.redactedExcerpt).not.toContain(rawToken);
    expect(finding.evidence?.redactedExcerpt).toContain('[REDACTED_');
    const expectedDigest = createHash('sha256')
      .update(finding.evidence!.redactedExcerpt!, 'utf8')
      .digest('hex');
    expect(finding.evidence?.digestSha256).toBe(expectedDigest);
  });

  it('parses Trivy JSON vulnerabilities (SCA) and misconfigurations (IAC)', () => {
    const report = JSON.stringify({
      Metadata: { Version: '0.58.1' },
      Results: [
        {
          Target: 'package-lock.json',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2024-12345',
              PkgName: 'lodash',
              InstalledVersion: '4.17.20',
              FixedVersion: '4.17.21',
              Severity: 'HIGH',
              Title: 'Prototype Pollution in lodash',
              CweIDs: ['CWE-1321'],
              PrimaryURL: 'https://avd.aquasec.com/nvd/cve-2024-12345',
            },
          ],
        },
        {
          Target: 'infra/Dockerfile',
          Misconfigurations: [
            {
              AVDID: 'AVD-DS-0002',
              Title: 'Root user',
              Message: 'Specify at least 1 USER command in Dockerfile',
              Severity: 'MEDIUM',
              CauseMetadata: { StartLine: 1, EndLine: 1 },
            },
          ],
        },
      ],
    });

    const parsed = parseTrivyReport(report, WORKSPACE_PATH);
    expect(parsed.scannerVersion).toBe('0.58.1');
    expect(parsed.findings).toHaveLength(2);
    expect(parsed.findings[0]!.category).toBe(FindingCategoryValue.SCA);
    expect(parsed.findings[0]!.cveIds).toEqual(['CVE-2024-12345']);
    expect(parsed.findings[1]!.category).toBe(FindingCategoryValue.IAC);
    expect(parsed.findings[1]!.location.filePath).toBe('infra/Dockerfile');
  });

  it('parses OSV-Scanner JSON results into SCA findings', () => {
    const report = JSON.stringify({
      results: [
        {
          source: { path: '/workspace/package-lock.json' },
          packages: [
            {
              package: { name: 'minimist', version: '1.2.5', ecosystem: 'npm' },
              vulnerabilities: [
                {
                  id: 'GHSA-xvch-5gv4-984h',
                  aliases: ['CVE-2021-44906'],
                  summary: 'Prototype Pollution in minimist',
                  database_specific: { severity: 'CRITICAL' },
                  references: [{ url: 'https://github.com/advisories/GHSA-xvch-5gv4-984h' }],
                },
              ],
            },
          ],
        },
      ],
    });

    const parsed = parseOsvReport(report, WORKSPACE_PATH, '1.9.1');
    expect(parsed.findings).toHaveLength(1);
    const finding = parsed.findings[0]!;
    expect(finding.scannerName).toBe('osv');
    expect(finding.category).toBe(FindingCategoryValue.SCA);
    expect(finding.severity).toBe(Severity.CRITICAL);
    expect(finding.cveIds).toEqual(['CVE-2021-44906']);
    expect(finding.location.filePath).toBe('package-lock.json');
  });

  it('fails explicitly when Trivy or OSV offline DB directories are missing', async () => {
    const logger = createWorkerLogger('silent');
    const ac = new AbortController();
    const executor: ScannerCommandExecutor = vi.fn();

    await expect(
      trivyAdapter.run({
        workspacePath: WORKSPACE_PATH,
        config: makeConfig({ scannerTrivyCacheDir: undefined }),
        signal: ac.signal,
        logger,
        executor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_DB_UNAVAILABLE' });

    await expect(
      osvAdapter.run({
        workspacePath: WORKSPACE_PATH,
        config: makeConfig({ scannerOsvLocalDbDir: undefined }),
        signal: ac.signal,
        logger,
        executor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_DB_UNAVAILABLE' });

    expect(executor).not.toHaveBeenCalled();
  });

  it('rejects malformed reports and nonzero error exits across adapters', async () => {
    const logger = createWorkerLogger('silent');
    const ac = new AbortController();

    const malformedExecutor: ScannerCommandExecutor = async () => ({
      exitCode: 0,
      stdout: '{not-json',
      stderr: '',
      timedOut: false,
      aborted: false,
    });

    await expect(
      semgrepAdapter.run({
        workspacePath: WORKSPACE_PATH,
        config: makeConfig(),
        signal: ac.signal,
        logger,
        executor: malformedExecutor,
      })
    ).rejects.toBeInstanceOf(ScannerExecutionError);

    const failExitExecutor: ScannerCommandExecutor = async () => ({
      exitCode: 2,
      stdout: '',
      stderr: 'fatal error',
      timedOut: false,
      aborted: false,
    });

    await expect(
      gitleaksAdapter.run({
        workspacePath: WORKSPACE_PATH,
        config: makeConfig(),
        signal: ac.signal,
        logger,
        executor: failExitExecutor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_EXECUTION_FAILED' });
  });

  it('runs scanner pipeline with stage updates and stops cleanly on timeout/failure without fabricating completion', async () => {
    const logger = createWorkerLogger('silent');
    const ac = new AbortController();
    const recordedStages: ScannerStageSummary[][] = [];

    const executor: ScannerCommandExecutor = async (req) => {
      if (req.scannerName === 'semgrep') {
        return {
          exitCode: 0,
          stdout: JSON.stringify({ version: '1.99.0', results: [] }),
          stderr: '',
          timedOut: false,
          aborted: false,
        };
      }
      return {
        exitCode: null,
        stdout: '',
        stderr: '',
        timedOut: true,
        aborted: false,
      };
    };

    const result = await runScannerPipeline({
      workspacePath: WORKSPACE_PATH,
      config: makeConfig(),
      signal: ac.signal,
      logger,
      executor,
      onStagesUpdated: async (stages) => {
        recordedStages.push(stages.map((s) => ({ ...s })));
      },
    });

    expect(result.status).toBe('FAILED');
    expect(result.retryable).toBe(true);
    expect(result.stages.map((s) => [s.scannerName, s.status, s.failureCode])).toEqual([
      ['semgrep', 'COMPLETED', null],
      ['gitleaks', 'TIMED_OUT', 'SCANNER_TIMEOUT'],
      ['trivy', 'SKIPPED', 'PRIOR_STAGE_FAILED'],
      ['osv', 'SKIPPED', 'PRIOR_STAGE_FAILED'],
    ]);
    expect(recordedStages.length).toBeGreaterThanOrEqual(3);
  });

  it('validates pinned container images and rejects :latest or untagged references', () => {
    expect(isPinnedContainerImageReference('aquasec/trivy:0.58.1')).toBe(true);
    expect(isPinnedContainerImageReference(`aquasec/trivy@sha256:${'a'.repeat(64)}`)).toBe(true);
    expect(isPinnedContainerImageReference('aquasec/trivy:latest')).toBe(false);
    expect(isPinnedContainerImageReference('aquasec/trivy')).toBe(false);
    expect(isPinnedContainerImageReference('localhost:5000/trivy')).toBe(false);
  });

  it('verifies offline Trivy DB, OSV DB, and local Semgrep rulesets accurately', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'vs-diag-test-'));
    try {
      const trivyDir = path.join(tmp, 'trivy');
      await mkdir(path.join(trivyDir, 'db'), { recursive: true });
      await writeFile(path.join(trivyDir, 'db', 'trivy.db'), 'sqlite-stub');
      await writeFile(
        path.join(trivyDir, 'db', 'metadata.json'),
        JSON.stringify({ Version: 2, UpdatedAt: '2026-12-01T00:00:00Z' })
      );
      expect((await verifyTrivyOfflineDb(trivyDir)).ok).toBe(true);
      expect((await verifyTrivyOfflineDb(path.join(tmp, 'missing'))).ok).toBe(false);

      const osvDir = path.join(tmp, 'osv');
      await mkdir(path.join(osvDir, 'npm'), { recursive: true });
      await writeFile(path.join(osvDir, 'npm', 'all.zip'), 'PK\x03\x04stub');
      expect((await verifyOsvOfflineDb(osvDir)).ok).toBe(true);
      expect((await verifyOsvOfflineDb(tmp)).ok).toBe(false);

      const rulesDir = path.join(tmp, 'rules');
      await mkdir(rulesDir, { recursive: true });
      await writeFile(path.join(rulesDir, 'baseline.yml'), 'rules: []\n');
      expect((await verifySemgrepLocalRules(rulesDir)).ok).toBe(true);
      expect((await verifySemgrepLocalRules(path.join(tmp, 'no-rules'))).ok).toBe(false);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('fails Semgrep in docker mode when local rules directory is not configured', async () => {
    const logger = createWorkerLogger('silent');
    const ac = new AbortController();
    const executor: ScannerCommandExecutor = vi.fn();

    await expect(
      semgrepAdapter.run({
        workspacePath: WORKSPACE_PATH,
        config: makeConfig({ scannerSemgrepRulesDir: undefined }),
        signal: ac.signal,
        logger,
        executor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_RULESET_UNAVAILABLE' });
    expect(executor).not.toHaveBeenCalled();
  });

  it('runs runtime diagnostics and reports READY or NOT_READY without leaking secrets', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'vs-runtime-diag-'));
    try {
      const trivyDir = path.join(tmp, 'trivy');
      await mkdir(path.join(trivyDir, 'db'), { recursive: true });
      await writeFile(path.join(trivyDir, 'db', 'trivy.db'), 'db');
      await writeFile(path.join(trivyDir, 'db', 'metadata.json'), '{"Version":2}');

      const osvDir = path.join(tmp, 'osv');
      await mkdir(path.join(osvDir, 'npm'), { recursive: true });
      await writeFile(path.join(osvDir, 'npm', 'all.zip'), 'zip');

      const rulesDir = path.join(tmp, 'rules');
      await mkdir(rulesDir, { recursive: true });
      await writeFile(path.join(rulesDir, 'baseline.yml'), 'rules: []');

      const readyReport = await runScannerRuntimeDiagnostics({
        config: makeConfig({
          scannerTrivyCacheDir: trivyDir,
          scannerOsvLocalDbDir: osvDir,
          scannerSemgrepRulesDir: rulesDir,
        }),
        commandRunner: async (_cmd, args) => {
          if (args[0] === 'info') {
            return { exitCode: 0, stdout: '29.10.1', stderr: '' };
          }
          return {
            exitCode: 0,
            stdout: 'sha256:123456|repo/img@sha256:abcdef',
            stderr: '',
          };
        },
      });
      expect(readyReport.provisioningStatus).toBe('READY');
      expect(readyReport.configurationStatus).toBe('READY');
      expect(readyReport.executionVerificationStatus).toBe('NOT_VERIFIED');
      expect(readyReport.overallStatus).toBe('PROVISIONED_NOT_VERIFIED');
      expect(readyReport.images).toHaveLength(4);

      const verifiedReport = await runScannerRuntimeDiagnostics({
        config: makeConfig({
          scannerTrivyCacheDir: trivyDir,
          scannerOsvLocalDbDir: osvDir,
          scannerSemgrepRulesDir: rulesDir,
        }),
        commandRunner: async (_cmd, args) => {
          if (args[0] === 'info') {
            return { exitCode: 0, stdout: '29.10.1', stderr: '' };
          }
          return {
            exitCode: 0,
            stdout: 'sha256:123456|repo/img@sha256:abcdef',
            stderr: '',
          };
        },
        executionVerification: {
          semgrep: 'PASS',
          gitleaks: 'PASS',
          trivy: 'PASS',
          osv: 'PASS',
        },
      });
      expect(verifiedReport.overallStatus).toBe('READY');
      expect(verifiedReport.executionVerificationStatus).toBe('VERIFIED');

      const failedExecReport = await runScannerRuntimeDiagnostics({
        config: makeConfig({
          scannerTrivyCacheDir: trivyDir,
          scannerOsvLocalDbDir: osvDir,
          scannerSemgrepRulesDir: rulesDir,
        }),
        commandRunner: async (_cmd, args) => {
          if (args[0] === 'info') {
            return { exitCode: 0, stdout: '29.10.1', stderr: '' };
          }
          return {
            exitCode: 0,
            stdout: 'sha256:123456|repo/img@sha256:abcdef',
            stderr: '',
          };
        },
        executionVerification: {
          semgrep: 'PASS',
          gitleaks: 'PASS',
          trivy: 'FAIL',
          osv: 'PASS',
        },
      });
      expect(failedExecReport.overallStatus).toBe('NOT_READY');
      expect(failedExecReport.executionVerificationStatus).toBe('FAILED');

      const missingReport = await runScannerRuntimeDiagnostics({
        config: makeConfig({
          scannerTrivyCacheDir: trivyDir,
          scannerOsvLocalDbDir: osvDir,
          scannerSemgrepRulesDir: rulesDir,
        }),
        commandRunner: async (_cmd, args) => {
          if (args[0] === 'info') {
            return { exitCode: 0, stdout: '29.10.1', stderr: '' };
          }
          return { exitCode: 1, stdout: '', stderr: 'No such image' };
        },
      });
      expect(missingReport.overallStatus).toBe('NOT_READY');
      expect(missingReport.checks.some((c) => c.status === 'FAIL')).toBe(true);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('enforces provisioned image identity and fails closed on missing manifest or digest mismatch', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'vs-img-verify-'));
    const validDigest = `sha256:${'a'.repeat(64)}`;
    const wrongDigest = `sha256:${'b'.repeat(64)}`;
    const manifestPath = path.join(tmp, 'provision-manifest.json');

    try {
      await expect(
        verifyProvisionedScannerImage({
          scannerName: 'trivy',
          configuredImage: 'aquasec/trivy:0.58.1',
          manifestPath: undefined,
        })
      ).rejects.toMatchObject({ code: 'SCANNER_IMAGE_INTEGRITY_ERROR' });

      await expect(
        verifyProvisionedScannerImage({
          scannerName: 'trivy',
          configuredImage: 'aquasec/trivy:0.58.1',
          manifestPath: path.join(tmp, 'nonexistent.json'),
        })
      ).rejects.toMatchObject({ code: 'SCANNER_IMAGE_INTEGRITY_ERROR' });

      await writeFile(
        manifestPath,
        JSON.stringify({
          images: {
            trivy: {
              image: 'aquasec/trivy:0.58.1',
              id: validDigest,
              repoDigests: [`aquasec/trivy@${validDigest}`],
            },
          },
        })
      );

      // Configured image differs from manifest
      await expect(
        verifyProvisionedScannerImage({
          scannerName: 'trivy',
          configuredImage: 'aquasec/trivy:0.59.0',
          manifestPath,
        })
      ).rejects.toMatchObject({ code: 'SCANNER_IMAGE_INTEGRITY_ERROR' });

      // Digest mismatch from Docker daemon
      await expect(
        verifyProvisionedScannerImage({
          scannerName: 'trivy',
          configuredImage: 'aquasec/trivy:0.58.1',
          manifestPath,
          commandRunner: async () => ({
            exitCode: 0,
            stdout: `${wrongDigest}|aquasec/trivy@${wrongDigest}`,
            stderr: '',
          }),
        })
      ).rejects.toMatchObject({ code: 'SCANNER_IMAGE_INTEGRITY_ERROR' });

      // Exact match resolves to immutable repoDigest
      const verified = await verifyProvisionedScannerImage({
        scannerName: 'trivy',
        configuredImage: 'aquasec/trivy:0.58.1',
        manifestPath,
        commandRunner: async () => ({
          exitCode: 0,
          stdout: `${validDigest}|aquasec/trivy@${validDigest}`,
          stderr: '',
        }),
      });
      expect(verified.verifiedImageRef).toBe(`aquasec/trivy@${validDigest}`);
      expect(verified.imageId).toBe(validDigest);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
});
