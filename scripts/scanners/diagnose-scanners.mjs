#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScannerRuntimeDiagnostics } from '../../workers/security-worker/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const defaultCache = path.resolve(
  process.env.SCANNER_CACHE_DIR || path.join(REPO_ROOT, '.scanner-cache')
);

const report = await runScannerRuntimeDiagnostics({
  config: {
    scannerExecutionMode: process.env.SCANNER_EXECUTION_MODE === 'local' ? 'local' : 'docker',
    enabledScanners: (process.env.SCANNER_ENABLED_SCANNERS || 'semgrep,gitleaks,trivy,osv')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
    scannerImages: {
      semgrep: process.env.SCANNER_SEMGREP_IMAGE || 'returntocorp/semgrep:1.99.0',
      gitleaks: process.env.SCANNER_GITLEAKS_IMAGE || 'zricethezav/gitleaks:v8.21.2',
      trivy: process.env.SCANNER_TRIVY_IMAGE || 'aquasec/trivy:0.58.1',
      osv: process.env.SCANNER_OSV_IMAGE || 'ghcr.io/google/osv-scanner:v1.9.1',
    },
    scannerTrivyCacheDir:
      process.env.SCANNER_TRIVY_CACHE_DIR || path.join(defaultCache, 'trivy-cache'),
    scannerOsvLocalDbDir: process.env.SCANNER_OSV_LOCAL_DB_DIR || path.join(defaultCache, 'osv-db'),
    scannerSemgrepRulesDir:
      process.env.SCANNER_SEMGREP_RULES_DIR || path.join(defaultCache, 'semgrep-rules'),
    scannerProvisionManifestPath:
      process.env.SCANNER_PROVISION_MANIFEST_PATH ||
      path.join(defaultCache, 'provision-manifest.json'),
    scannerSemgrepRuleset: process.env.SCANNER_SEMGREP_RULESET || '/semgrep-rules',
    workspaceParentDir: process.env.WORKER_WORKSPACE_DIR,
    workspaceHostParentDir: process.env.WORKER_WORKSPACE_HOST_DIR,
    scannerCacheDir: process.env.SCANNER_CACHE_DIR,
    scannerCacheHostDir: process.env.SCANNER_CACHE_HOST_DIR,
  },
});

console.log(JSON.stringify(report, null, 2));
if (report.overallStatus === 'NOT_READY') {
  process.exit(1);
}
