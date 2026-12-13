import { execFile, spawn } from 'node:child_process';
import net from 'node:net';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const MONGO_IMAGE = `mongo:${process.env.MONGO_IMAGE_TAG || 'latest'}`;
const REDIS_IMAGE = `redis:${process.env.REDIS_IMAGE_TAG || '7-alpine'}`;
const EPHEMERAL_REDIS_PASSWORD = 'vibeshield_e2e_redis_pass';

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close(() => reject(new Error('Unable to resolve ephemeral port')));
        return;
      }
      const { port } = address;
      server.close((err) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(port);
      });
    });
  });
}

async function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function execDocker(args) {
  const { stdout } = await execFileAsync('docker', args, { encoding: 'utf8' });
  return stdout.trim();
}

async function waitForMongosh(containerName, port, evalScript, expectedOutput) {
  const deadline = Date.now() + 45_000;
  while (Date.now() < deadline) {
    try {
      const output = await execDocker([
        'exec',
        containerName,
        'mongosh',
        '--port',
        String(port),
        '--quiet',
        '--eval',
        evalScript,
      ]);
      if (output.includes(expectedOutput)) {
        return;
      }
    } catch {
      // Container mongod is still initializing
    }
    await sleep(300);
  }
  throw new Error(`Timed out waiting for MongoDB readiness in container ${containerName}`);
}

async function waitForRedis(containerName, port, password) {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    try {
      const output = await execDocker([
        'exec',
        containerName,
        'redis-cli',
        '-h',
        '127.0.0.1',
        '-p',
        String(port),
        '-a',
        password,
        '--no-auth-warning',
        'ping',
      ]);
      if (output.includes('PONG')) {
        return;
      }
    } catch {
      // Redis container is still starting
    }
    await sleep(200);
  }
  throw new Error(`Timed out waiting for Redis readiness in container ${containerName}`);
}

async function runVitestE2E(envOverrides, extraArgs = []) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      'pnpm',
      ['exec', 'vitest', 'run', '--config', 'vitest.e2e.config.mts', ...extraArgs],
      {
        stdio: 'inherit',
        env: {
          ...process.env,
          ...envOverrides,
        },
      }
    );

    child.on('error', reject);
    child.on('exit', (code) => {
      resolve(code ?? 1);
    });
  });
}

async function main() {
  const extraVitestArgs = process.argv.slice(2);
  if (process.env.MONGODB_INTEGRATION_URI && process.env.REDIS_INTEGRATION_URI) {
    console.log('[e2e] Using pre-configured MONGODB_INTEGRATION_URI and REDIS_INTEGRATION_URI.');
    const exitCode = await runVitestE2E({}, extraVitestArgs);
    process.exit(exitCode);
  }

  try {
    await execDocker(['info']);
  } catch {
    console.error(
      '[e2e] Docker daemon is not accessible and MONGODB_INTEGRATION_URI / REDIS_INTEGRATION_URI are not set.'
    );
    process.exit(1);
  }

  const rsPort = await getFreePort();
  const redisPort = await getFreePort();
  const suffix = `${process.pid}-${Date.now()}`;
  const rsContainer = `vibeshield-e2e-mongo-rs-${suffix}`;
  const redisContainer = `vibeshield-e2e-redis-${suffix}`;

  const cleanup = async () => {
    await Promise.allSettled([
      execDocker(['rm', '-f', rsContainer]),
      execDocker(['rm', '-f', redisContainer]),
    ]);
  };

  process.on('SIGINT', async () => {
    await cleanup();
    process.exit(130);
  });
  process.on('SIGTERM', async () => {
    await cleanup();
    process.exit(143);
  });

  try {
    console.log(
      `[e2e] Starting ephemeral MongoDB replica set (${MONGO_IMAGE}) on port ${rsPort}...`
    );
    await execDocker([
      'run',
      '-d',
      '--rm',
      '--name',
      rsContainer,
      '-p',
      `127.0.0.1:${rsPort}:${rsPort}`,
      MONGO_IMAGE,
      '--replSet',
      'rs0',
      '--port',
      String(rsPort),
      '--bind_ip_all',
    ]);

    console.log(`[e2e] Starting ephemeral Redis (${REDIS_IMAGE}) on port ${redisPort}...`);
    await execDocker([
      'run',
      '-d',
      '--rm',
      '--name',
      redisContainer,
      '-p',
      `127.0.0.1:${redisPort}:6379`,
      REDIS_IMAGE,
      'redis-server',
      '--requirepass',
      EPHEMERAL_REDIS_PASSWORD,
      '--save',
      '',
      '--appendonly',
      'no',
    ]);

    await waitForMongosh(rsContainer, rsPort, 'db.runCommand({ ping: 1 }).ok', '1');
    await execDocker([
      'exec',
      rsContainer,
      'mongosh',
      '--port',
      String(rsPort),
      '--quiet',
      '--eval',
      `rs.initiate({_id: 'rs0', members: [{ _id: 0, host: '127.0.0.1:${rsPort}' }]})`,
    ]);
    await waitForMongosh(rsContainer, rsPort, 'db.hello().isWritablePrimary', 'true');
    await waitForRedis(redisContainer, 6379, EPHEMERAL_REDIS_PASSWORD);

    const replicaUri = `mongodb://127.0.0.1:${rsPort}/vibeshield_e2e?replicaSet=rs0`;
    const redisUri = `redis://:${EPHEMERAL_REDIS_PASSWORD}@127.0.0.1:${redisPort}/0`;

    const exitCode = await runVitestE2E(
      {
        MONGODB_INTEGRATION_URI: replicaUri,
        REDIS_INTEGRATION_URI: redisUri,
      },
      extraVitestArgs
    );
    process.exitCode = exitCode;
  } finally {
    console.log('[e2e] Cleaning up ephemeral MongoDB and Redis containers...');
    await cleanup();
  }
}

main().catch((error) => {
  console.error('[e2e] Runner failed:', error);
  process.exit(1);
});
