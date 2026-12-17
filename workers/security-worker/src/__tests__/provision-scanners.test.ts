import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../../..');
const PROVISION_SCRIPT = path.join(REPO_ROOT, 'scripts/scanners/provision-scanners.mjs');

const tempDirs: string[] = [];

function createTempCacheDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'vs-provision-test-'));
  tempDirs.push(dir);
  return dir;
}

function runProvisionScript(args: string[], extraEnv: Record<string, string | undefined> = {}) {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const key of [
    'SCANNER_CACHE_DIR',
    'SCANNER_TRIVY_CACHE_DIR',
    'SCANNER_OSV_LOCAL_DB_DIR',
    'SCANNER_SEMGREP_RULES_DIR',
    'SCANNER_PROVISION_MANIFEST_PATH',
  ]) {
    delete env[key];
  }
  for (const [k, v] of Object.entries(extraEnv)) {
    if (v === undefined) {
      delete env[k];
    } else {
      env[k] = v;
    }
  }
  return spawnSync(process.execPath, [PROVISION_SCRIPT, ...args], {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('provision-scanners.mjs layout & path validation', () => {
  it('provisions semgrep rules and manifest strictly under --cache-dir and passes --verify-only', () => {
    const cacheDir = createTempCacheDir();
    const res = runProvisionScript(
      ['--cache-dir', cacheDir, '--skip-images', '--skip-trivy-db', '--skip-osv-db'],
      {
        SCANNER_CACHE_DIR: cacheDir,
        SCANNER_TRIVY_CACHE_DIR: path.join(cacheDir, 'trivy-cache'),
        SCANNER_OSV_LOCAL_DB_DIR: path.join(cacheDir, 'osv-db'),
        SCANNER_SEMGREP_RULES_DIR: path.join(cacheDir, 'semgrep-rules'),
        SCANNER_PROVISION_MANIFEST_PATH: path.join(cacheDir, 'provision-manifest.json'),
      }
    );

    expect(res.status).toBe(0);
    expect(res.stdout).toContain(`Target cache directory: ${cacheDir}`);
    const rulesFile = path.join(cacheDir, 'semgrep-rules', 'vibeshield-baseline.yml');
    const manifestPath = path.join(cacheDir, 'provision-manifest.json');
    expect(existsSync(rulesFile)).toBe(true);
    expect(existsSync(manifestPath)).toBe(true);

    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    expect(manifest.semgrepRules.file).toBe(rulesFile);

    const verifyRes = runProvisionScript([
      '--cache-dir',
      cacheDir,
      '--verify-only',
      '--skip-trivy-db',
      '--skip-osv-db',
    ]);
    expect(verifyRes.status).toBe(0);
    expect(verifyRes.stdout).toContain(`Verified cache layout under ${cacheDir}`);
  });

  it('fails loudly when --cache-dir has no value instead of silently falling back to repo root', () => {
    const res = runProvisionScript(['--cache-dir']);
    expect(res.status).toBe(1);
    expect(res.stderr).toContain('--cache-dir requires a non-empty directory path');
  });

  it('fails loudly when a subpath override points outside SCANNER_CACHE_DIR', () => {
    const cacheDir = createTempCacheDir();
    const outsideDir = createTempCacheDir();
    const res = runProvisionScript(['--verify-only'], {
      SCANNER_CACHE_DIR: cacheDir,
      SCANNER_TRIVY_CACHE_DIR: path.join(outsideDir, 'trivy-cache'),
    });

    expect(res.status).toBe(1);
    expect(res.stderr).toContain('SCANNER_TRIVY_CACHE_DIR');
    expect(res.stderr).toContain('must be strictly inside base cache directory');
  });
});
