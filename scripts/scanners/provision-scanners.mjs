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

const args = new Set(process.argv.slice(2));
const cacheDirArgIndex = process.argv.indexOf('--cache-dir');
const baseCacheDir =
  cacheDirArgIndex !== -1 && process.argv[cacheDirArgIndex + 1]
    ? path.resolve(process.argv[cacheDirArgIndex + 1])
    : path.resolve(process.env.SCANNER_CACHE_DIR || path.join(REPO_ROOT, '.scanner-cache'));

const trivyCacheDir = path.resolve(
  process.env.SCANNER_TRIVY_CACHE_DIR || path.join(baseCacheDir, 'trivy-cache')
);
const osvDbDir = path.resolve(
  process.env.SCANNER_OSV_LOCAL_DB_DIR || path.join(baseCacheDir, 'osv-db')
);
const semgrepRulesDir = path.resolve(
  process.env.SCANNER_SEMGREP_RULES_DIR || path.join(baseCacheDir, 'semgrep-rules')
);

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

async function provisionOsvEcosystem(ecosystem) {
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

async function main() {
  mkdirSync(baseCacheDir, { recursive: true });
  const manifest = {
    provisionedAt: new Date().toISOString(),
    images: {},
    trivyDb: null,
    osvDb: [],
    semgrepRules: null,
  };

  if (!args.has('--skip-images')) {
    for (const [name, image] of Object.entries(DEFAULT_IMAGES)) {
      assertPinnedImage(name, image);
      console.log(`[provision] Pulling pinned image ${name}: ${image}`);
      runDocker(['pull', image], `pull ${image}`);
      manifest.images[name] = inspectImage(image);
    }
  }

  if (!args.has('--skip-semgrep-rules')) {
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

  if (!args.has('--skip-trivy-db')) {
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

  if (!args.has('--skip-osv-db')) {
    const ecosystems = (process.env.OSV_PROVISION_ECOSYSTEMS || 'npm')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const eco of ecosystems) {
      manifest.osvDb.push(await provisionOsvEcosystem(eco));
    }
    console.log('[provision] OSV offline DB verified.');
  }

  const manifestPath = path.join(baseCacheDir, 'provision-manifest.json');
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  console.log(`[provision] Completed successfully. Manifest written to ${manifestPath}`);
}

main().catch((err) => {
  console.error(`[provision] ERROR: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
