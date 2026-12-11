import { createHash } from 'node:crypto';
import { cp, mkdtemp, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FindingCategoryValue, isSafeRepositoryRelativePath } from '@vibeshield/types';
import {
  createWorkerLogger,
  defaultScannerCommandExecutor,
  gitleaksAdapter,
  osvAdapter,
  runScannerRuntimeDiagnostics,
  semgrepAdapter,
  trivyAdapter,
  type ScannerAdapter,
  type ScannerDiagnosticsReport,
  type WorkerConfig,
} from '../index.js';

const SMOKE_ENABLED = process.env.RUN_SCANNER_SMOKE_TESTS === '1';
const REPO_ROOT = path.resolve(import.meta.dirname, '../../../..');
const FIXTURE_DIR = path.resolve(import.meta.dirname, './fixtures/smoke-repo');
const DEFAULT_CACHE_DIR = path.resolve(
  process.env.SCANNER_CACHE_DIR || path.join(REPO_ROOT, '.scanner-cache')
);

function buildSmokeConfig(): WorkerConfig {
  return {
    nodeEnv: 'test',
    logLevel: 'silent',
    mongodbUri: 'mongodb://127.0.0.1:27017/vibeshield_smoke',
    mongodbConnectTimeoutMs: 5000,
    redisUrl: 'redis://127.0.0.1:6379/0',
    redisConnectTimeoutMs: 5000,
    redisMaxReconnectAttempts: 3,
    concurrency: 1,
    lockDuration: 75_000,
    stalledInterval: 30_000,
    maxStalledCount: 2,
    maxStartedAttempts: 5,
    leaseDurationMs: 60_000,
    heartbeatIntervalMs: 20_000,
    shutdownGraceMs: 10_000,
    queuePrefix: 'vibeshield',
    scannerExecutionMode: 'docker',
    scannerTimeoutMs: 120_000,
    scannerMaxOutputBytes: 16_777_216,
    scannerContainerMemory: '2048m',
    scannerContainerCpus: '1.0',
    scannerContainerPidsLimit: 128,
    scannerImages: {
      semgrep: process.env.SCANNER_SEMGREP_IMAGE || 'returntocorp/semgrep:1.99.0',
      gitleaks: process.env.SCANNER_GITLEAKS_IMAGE || 'zricethezav/gitleaks:v8.21.2',
      trivy: process.env.SCANNER_TRIVY_IMAGE || 'aquasec/trivy:0.58.1',
      osv: process.env.SCANNER_OSV_IMAGE || 'ghcr.io/google/osv-scanner:v1.9.1',
    },
    scannerSemgrepRulesDir:
      process.env.SCANNER_SEMGREP_RULES_DIR || path.join(DEFAULT_CACHE_DIR, 'semgrep-rules'),
    scannerProvisionManifestPath:
      process.env.SCANNER_PROVISION_MANIFEST_PATH ||
      path.join(DEFAULT_CACHE_DIR, 'provision-manifest.json'),
    scannerSemgrepRuleset: '/semgrep-rules',
    scannerTrivyCacheDir:
      process.env.SCANNER_TRIVY_CACHE_DIR || path.join(DEFAULT_CACHE_DIR, 'trivy-cache'),
    scannerOsvLocalDbDir:
      process.env.SCANNER_OSV_LOCAL_DB_DIR || path.join(DEFAULT_CACHE_DIR, 'osv-db'),
    enabledScanners: ['semgrep', 'gitleaks', 'trivy', 'osv'],
  };
}

describe.skipIf(!SMOKE_ENABLED)('Real Scanner Container Smoke Tests', () => {
  let workspaceDir = '';
  let config: WorkerConfig;
  let diagnostics: ScannerDiagnosticsReport;
  const logger = createWorkerLogger('silent');

  beforeAll(async () => {
    config = buildSmokeConfig();
    diagnostics = await runScannerRuntimeDiagnostics({ config });
    workspaceDir = await mkdtemp(path.join(os.tmpdir(), 'vs-smoke-ws-'));
    await cp(FIXTURE_DIR, workspaceDir, { recursive: true });
  });

  afterAll(async () => {
    if (workspaceDir) {
      await rm(workspaceDir, { recursive: true, force: true }).catch(() => undefined);
    }
  });

  async function runRealSmokeForAdapter(
    adapter: ScannerAdapter,
    requiredCheckId?: string
  ): Promise<void> {
    const imgDiag = diagnostics.images.find((i) => i.scannerName === adapter.scannerName);
    const artifactCheck = requiredCheckId
      ? diagnostics.checks.find((c) => c.id === requiredCheckId)
      : undefined;

    if (!diagnostics.dockerAvailable) {
      console.warn(`[SMOKE] ${adapter.scannerName}: NOT RUN (Docker daemon unavailable)`);
      return;
    }
    if (!imgDiag?.present) {
      console.warn(
        `[SMOKE] ${adapter.scannerName}: NOT RUN (${imgDiag?.error ?? 'Image missing locally'})`
      );
      return;
    }
    if (artifactCheck && artifactCheck.status !== 'PASS') {
      console.warn(`[SMOKE] ${adapter.scannerName}: NOT RUN (${artifactCheck.summary})`);
      return;
    }

    const ac = new AbortController();
    const res = await adapter.run({
      workspacePath: workspaceDir,
      config,
      signal: ac.signal,
      logger,
      executor: defaultScannerCommandExecutor,
    });

    expect(res.stage.status).toBe('COMPLETED');
    expect(res.findings.length).toBeGreaterThanOrEqual(1);

    for (const f of res.findings) {
      expect(isSafeRepositoryRelativePath(f.location.filePath)).toBe(true);
      expect(f.fingerprint).toMatch(/^[a-f0-9]{64}$/);
      if (f.evidence?.redactedExcerpt) {
        expect(f.evidence.redactedExcerpt).not.toContain('AKIAIOSFODNN7VBSLD99');
        const expectedDigest = createHash('sha256')
          .update(f.evidence.redactedExcerpt, 'utf8')
          .digest('hex');
        expect(f.evidence.digestSha256).toBe(expectedDigest);
      }
    }

    if (adapter.scannerName === 'trivy') {
      const categories = new Set(res.findings.map((f) => f.category));
      expect(categories.has(FindingCategoryValue.SCA)).toBe(true);
      expect(categories.has(FindingCategoryValue.IAC)).toBe(true);
    }

    console.info(
      `[SMOKE] ${adapter.scannerName}: PASS (findings=${res.findings.length}, version=${res.stage.scannerVersion ?? 'n/a'})`
    );
  }

  it('executes real Semgrep container against controlled fixture', async () => {
    await runRealSmokeForAdapter(semgrepAdapter, 'semgrep-local-rules');
  }, 120_000);

  it('executes real Gitleaks container against controlled fixture', async () => {
    await runRealSmokeForAdapter(gitleaksAdapter);
  }, 120_000);

  it('executes real Trivy container against controlled fixture (vuln + misconfig) and cleans up temp DB', async () => {
    await runRealSmokeForAdapter(trivyAdapter, 'trivy-offline-db');
    const tmpEntries = await readdir(os.tmpdir());
    expect(tmpEntries.filter((e) => e.startsWith('vs-trivy-db-'))).toEqual([]);
  }, 120_000);

  it('executes real OSV-Scanner container against controlled fixture', async () => {
    await runRealSmokeForAdapter(osvAdapter, 'osv-offline-db');
  }, 120_000);
});
