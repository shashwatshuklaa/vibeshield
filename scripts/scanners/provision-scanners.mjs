#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

const DEFAULT_IMAGES = {
  semgrep: process.env.SCANNER_SEMGREP_IMAGE || 'returntocorp/semgrep:1.99.0',
  gitleaks: process.env.SCANNER_GITLEAKS_IMAGE || 'zricethezav/gitleaks:v8.21.2',
  trivy: process.env.SCANNER_TRIVY_IMAGE || 'aquasec/trivy:0.58.1',
  osv: process.env.SCANNER_OSV_IMAGE || 'ghcr.io/google/osv-scanner:v1.9.1',
};

function parseCliArgs(argv) {
  const flags = new Set();
  let cacheDirOverride = null;

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') {
      continue;
    }
    if (token === '--cache-dir') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error('--cache-dir requires a non-empty directory path.');
      }
      cacheDirOverride = next;
      i += 1;
      continue;
    }
    if (token.startsWith('--cache-dir=')) {
      const value = token.slice('--cache-dir='.length);
      if (!value) {
        throw new Error('--cache-dir= requires a non-empty directory path.');
      }
      cacheDirOverride = value;
      continue;
    }
    if (token.startsWith('--')) {
      flags.add(token);
      continue;
    }
    throw new Error(`Unexpected positional argument: "${token}"`);
  }

  return { flags, cacheDirOverride };
}

function assertSubpathInsideBase(baseDir, childDir, label) {
  const rel = path.relative(baseDir, childDir);
  if (!rel || rel === '.' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(
      `Invalid scanner cache layout: ${label} ("${childDir}") must be strictly inside base cache directory ("${baseDir}"). Check SCANNER_CACHE_DIR and ${label} overrides.`
    );
  }
}

function resolveCacheLayout(argv, env = process.env) {
  const { flags, cacheDirOverride } = parseCliArgs(argv);
  const rawBase =
    cacheDirOverride || env.SCANNER_CACHE_DIR || path.join(REPO_ROOT, '.scanner-cache');
  const baseCacheDir = path.resolve(rawBase);

  if (!baseCacheDir || baseCacheDir === '/' || baseCacheDir.includes(',')) {
    throw new Error(
      `Invalid base scanner cache directory "${baseCacheDir}": must be a non-root directory without commas.`
    );
  }

  const trivyCacheDir = path.resolve(
    env.SCANNER_TRIVY_CACHE_DIR || path.join(baseCacheDir, 'trivy-cache')
  );
  const osvDbDir = path.resolve(env.SCANNER_OSV_LOCAL_DB_DIR || path.join(baseCacheDir, 'osv-db'));
  const semgrepRulesDir = path.resolve(
    env.SCANNER_SEMGREP_RULES_DIR || path.join(baseCacheDir, 'semgrep-rules')
  );
  const manifestPath = path.resolve(
    env.SCANNER_PROVISION_MANIFEST_PATH || path.join(baseCacheDir, 'provision-manifest.json')
  );

  assertSubpathInsideBase(baseCacheDir, trivyCacheDir, 'SCANNER_TRIVY_CACHE_DIR');
  assertSubpathInsideBase(baseCacheDir, osvDbDir, 'SCANNER_OSV_LOCAL_DB_DIR');
  assertSubpathInsideBase(baseCacheDir, semgrepRulesDir, 'SCANNER_SEMGREP_RULES_DIR');
  assertSubpathInsideBase(baseCacheDir, manifestPath, 'SCANNER_PROVISION_MANIFEST_PATH');

  return {
    flags,
    baseCacheDir,
    trivyCacheDir,
    osvDbDir,
    semgrepRulesDir,
    manifestPath,
  };
}

function assertPinnedImage(name, image) {
  if (
    !image ||
    image.endsWith(':latest') ||
    (!image.includes(':') && !image.includes('@sha256:'))
  ) {
    throw new Error(`Refusing unpinned or :latest image for ${name}: "${image}"`);
  }
}

function runDocker(dockerArgs, description) {
  const res = spawnSync('docker', dockerArgs, {
    stdio: 'inherit',
    shell: false,
  });
  if (res.status !== 0) {
    throw new Error(
      `Docker command failed (${description}) with exit code ${res.status ?? 'null'}`
    );
  }
}

function inspectImage(image) {
  const res = spawnSync(
    'docker',
    ['image', 'inspect', '--format', '{{.Id}}|{{join .RepoDigests ","}}', image],
    { encoding: 'utf8', shell: false }
  );
  if (res.status !== 0) {
    throw new Error(`Failed to inspect image ${image}: ${res.stderr}`);
  }
  const [id, digestsRaw] = res.stdout.trim().split('|');
  return {
    image,
    id: id || null,
    repoDigests: (digestsRaw || '').split(',').filter(Boolean),
  };
}

async function provisionOsvEcosystem(ecosystem, osvDbDir) {
  const ecoDir = path.join(osvDbDir, ecosystem);
  mkdirSync(ecoDir, { recursive: true });
  const targetZip = path.join(ecoDir, 'all.zip');
  const url = `https://osv-vulnerabilities.storage.googleapis.com/${ecosystem}/all.zip`;
  console.log(`[provision] Downloading OSV offline bundle (${ecosystem}) from ${url}...`);

  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`Failed to download OSV ${ecosystem} bundle: HTTP ${response.status}`);
  }
  const arrayBuf = await response.arrayBuffer();
  const buf = Buffer.from(arrayBuf);
  if (buf.length < 4 || buf[0] !== 0x50 || buf[1] !== 0x4b) {
    throw new Error(`Downloaded OSV ${ecosystem} bundle is not a valid ZIP archive.`);
  }
  await writeFile(targetZip, buf);
  const sha256 = createHash('sha256').update(buf).digest('hex');
  return { ecosystem, path: targetZip, bytes: buf.length, sha256 };
}

function verifyProvisionedLayout({
  flags,
  baseCacheDir,
  trivyCacheDir,
  osvDbDir,
  semgrepRulesDir,
  manifestPath,
  ecosystems,
}) {
  if (!existsSync(manifestPath) || statSync(manifestPath).size === 0) {
    throw new Error(`Provisioning manifest missing or empty at "${manifestPath}".`);
  }
  if (!flags.has('--skip-semgrep-rules')) {
    const rulesFile = path.join(semgrepRulesDir, 'vibeshield-baseline.yml');
    if (!existsSync(rulesFile) || statSync(rulesFile).size === 0) {
      throw new Error(`Semgrep rules file missing or empty at "${rulesFile}".`);
    }
  }
  if (!flags.has('--skip-trivy-db')) {
    const dbPath = path.join(trivyCacheDir, 'db', 'trivy.db');
    const metaPath = path.join(trivyCacheDir, 'db', 'metadata.json');
    if (!existsSync(dbPath) || !existsSync(metaPath) || statSync(dbPath).size === 0) {
      throw new Error(`Trivy offline DB verification failed under "${trivyCacheDir}".`);
    }
  }
  if (!flags.has('--skip-osv-db')) {
    for (const eco of ecosystems) {
      const zipPath = path.join(osvDbDir, eco, 'all.zip');
      if (!existsSync(zipPath) || statSync(zipPath).size === 0) {
        throw new Error(`OSV offline DB bundle missing or empty at "${zipPath}".`);
      }
    }
  }
  console.log(`[provision] Verified cache layout under ${baseCacheDir}`);
}

async function main() {
  const layout = resolveCacheLayout(process.argv.slice(2), process.env);
  const { flags, baseCacheDir, trivyCacheDir, osvDbDir, semgrepRulesDir, manifestPath } = layout;
  const ecosystems = (process.env.OSV_PROVISION_ECOSYSTEMS || 'npm')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  console.log(`[provision] Target cache directory: ${baseCacheDir}`);
  console.log(`[provision] Trivy cache directory:  ${trivyCacheDir}`);
  console.log(`[provision] OSV DB directory:       ${osvDbDir}`);
  console.log(`[provision] Semgrep rules dir:      ${semgrepRulesDir}`);
  console.log(`[provision] Manifest path:          ${manifestPath}`);

  if (flags.has('--verify-only')) {
    verifyProvisionedLayout({ ...layout, ecosystems });
    return;
  }

  mkdirSync(baseCacheDir, { recursive: true });
  const manifest = {
    provisionedAt: new Date().toISOString(),
    images: {},
    trivyDb: null,
    osvDb: [],
    semgrepRules: null,
  };

  if (!flags.has('--skip-images')) {
    for (const [name, image] of Object.entries(DEFAULT_IMAGES)) {
      assertPinnedImage(name, image);
      console.log(`[provision] Pulling pinned image ${name}: ${image}`);
      runDocker(['pull', image], `pull ${image}`);
      manifest.images[name] = inspectImage(image);
    }
  }

  if (!flags.has('--skip-semgrep-rules')) {
    mkdirSync(semgrepRulesDir, { recursive: true });
    const srcRules = path.join(__dirname, 'semgrep-baseline-rules.yml');
    const dstRules = path.join(semgrepRulesDir, 'vibeshield-baseline.yml');
    copyFileSync(srcRules, dstRules);
    const rulesSha256 = createHash('sha256').update(readFileSync(dstRules)).digest('hex');
    manifest.semgrepRules = {
      version: '1.0.0',
      file: dstRules,
      sha256: rulesSha256,
    };
    console.log(`[provision] Semgrep local baseline ruleset installed at ${dstRules}`);
  }

  if (!flags.has('--skip-trivy-db')) {
    mkdirSync(trivyCacheDir, { recursive: true });
    assertPinnedImage('trivy', DEFAULT_IMAGES.trivy);
    console.log(`[provision] Downloading Trivy offline DB into ${trivyCacheDir}...`);
    runDocker(
      [
        'run',
        '--rm',
        '-v',
        `${trivyCacheDir}:/root/.cache/trivy`,
        DEFAULT_IMAGES.trivy,
        'image',
        '--download-db-only',
      ],
      'trivy --download-db-only'
    );
    const dbPath = path.join(trivyCacheDir, 'db', 'trivy.db');
    const metaPath = path.join(trivyCacheDir, 'db', 'metadata.json');
    if (!existsSync(dbPath) || !existsSync(metaPath) || statSync(dbPath).size === 0) {
      throw new Error('Trivy offline DB verification failed after download.');
    }
    manifest.trivyDb = JSON.parse(readFileSync(metaPath, 'utf8'));
    console.log('[provision] Trivy offline DB verified.');
  }

  if (!flags.has('--skip-osv-db')) {
    for (const eco of ecosystems) {
      manifest.osvDb.push(await provisionOsvEcosystem(eco, osvDbDir));
    }
    console.log('[provision] OSV offline DB verified.');
  }

  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  verifyProvisionedLayout({ ...layout, ecosystems });
  console.log(`[provision] Completed successfully. Manifest written to ${manifestPath}`);
}

main().catch((err) => {
  console.error(`[provision] ERROR: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
