import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { createApp } from '../apps/api/dist/app.js';
import { prepareEphemeralTrivyDbCopy } from '../workers/security-worker/dist/index.js';

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * p));
  return Math.round(sorted[idx] * 100) / 100;
}

async function benchmarkApiHealthThroughput() {
  const app = createApp({
    health: {
      getDatabaseStatus: () => ({ state: 'connected', readyState: 1, isConnected: true }),
      pingDatabase: async () => true,
      getQueueStatus: () => ({
        enabled: true,
        state: 'connected',
        isConnected: true,
        required: true,
      }),
      pingQueue: async () => true,
    },
  });

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  const totalRequests = 400;
  const concurrency = 20;
  const latencies = [];
  let cursor = 0;

  const startedAt = performance.now();
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= totalRequests) break;
        const t0 = performance.now();
        const res = await fetch(`${baseUrl}/api/v1/health/ready`);
        if (res.status !== 200) {
          throw new Error(`Unexpected status ${res.status}`);
        }
        await res.arrayBuffer();
        latencies.push(performance.now() - t0);
      }
    })
  );
  const elapsedMs = performance.now() - startedAt;
  await new Promise((resolve) => server.close(resolve));

  latencies.sort((a, b) => a - b);
  return {
    totalRequests,
    concurrency,
    totalDurationMs: Math.round(elapsedMs * 100) / 100,
    rps: Math.round((totalRequests / (elapsedMs / 1000)) * 100) / 100,
    p50Ms: percentile(latencies, 0.5),
    p95Ms: percentile(latencies, 0.95),
    p99Ms: percentile(latencies, 0.99),
  };
}

async function benchmarkTrivyEphemeralDbCopy() {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'vs-bench-trivy-'));
  try {
    const cacheDir = path.join(tempRoot, 'cache');
    const scratchDir = path.join(tempRoot, 'scratch');
    await mkdir(path.join(cacheDir, 'db'), { recursive: true });
    await mkdir(scratchDir, { recursive: true });

    // 32 MiB synthetic database payload for reproducible I/O + SHA-256 measurement
    const payload = Buffer.alloc(32 * 1024 * 1024, 0x5a);
    const expectedSha = createHash('sha256').update(payload).digest('hex');
    await writeFile(path.join(cacheDir, 'db', 'trivy.db'), payload);
    await writeFile(path.join(cacheDir, 'db', 'metadata.json'), '{"Version":2}');

    const iterations = 5;
    const durations = [];
    for (let i = 0; i < iterations; i += 1) {
      const t0 = performance.now();
      const handle = await prepareEphemeralTrivyDbCopy({
        sourceCacheDir: cacheDir,
        tempParentDir: scratchDir,
      });
      if (handle.sourceDbSha256 !== expectedSha) {
        throw new Error('SHA-256 mismatch during Trivy DB benchmark');
      }
      await handle.cleanup();
      durations.push(performance.now() - t0);
    }
    durations.sort((a, b) => a - b);
    const avgMs = durations.reduce((a, b) => a + b, 0) / durations.length;
    return {
      payloadBytes: payload.byteLength,
      iterations,
      avgMs: Math.round(avgMs * 100) / 100,
      p95Ms: percentile(durations, 0.95),
    };
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
}

async function main() {
  const apiHealth = await benchmarkApiHealthThroughput();
  const trivyDbCopy = await benchmarkTrivyEphemeralDbCopy();
  console.log(
    JSON.stringify(
      {
        timestamp: new Date().toISOString(),
        nodeVersion: process.version,
        platform: `${process.platform}-${process.arch}`,
        benchmarks: {
          apiReadinessConcurrent: apiHealth,
          trivyEphemeralDbCopy32MiB: trivyDbCopy,
        },
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
