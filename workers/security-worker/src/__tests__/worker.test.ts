import { EventEmitter } from 'node:events';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { getDatabaseStatus, isDatabaseConnected } from '@vibeshield/database';
import { EnvValidationError } from '@vibeshield/env';
import {
  QUEUE_NAMES,
  UnrecoverableError,
  type Job,
  type ManagedWorkerHandle,
  type Processor,
  type ScanQueueJobPayload,
} from '@vibeshield/queue';
import {
  buildValidatedScanProcessor,
  clearSecurityScanProcessor,
  createSecurityWorkerRuntime,
  createWorkerLogger,
  hasSecurityScanProcessor,
  loadWorkerConfig,
  registerSecurityScanProcessor,
  SecurityWorkerError,
  startSecurityWorkerHost,
  type WorkerConfig,
  type WorkerDatabaseManagerLike,
} from '../index.js';

function createMockDbManager(
  overrides: Partial<{
    connectError: Error | null;
    disconnectError: Error | null;
  }> = {}
): WorkerDatabaseManagerLike & { connectCalls: number; disconnectCalls: number } {
  let connected = false;
  const mgr = {
    connectCalls: 0,
    disconnectCalls: 0,
    async connect(): Promise<void> {
      mgr.connectCalls += 1;
      if (overrides.connectError) {
        connected = false;
        throw overrides.connectError;
      }
      connected = true;
    },
    async disconnect(): Promise<void> {
      mgr.disconnectCalls += 1;
      if (overrides.disconnectError) {
        connected = false;
        throw overrides.disconnectError;
      }
      connected = false;
    },
    isConnected(): boolean {
      return connected;
    },
    getStatus() {
      return {
        state: connected ? ('connected' as const) : ('disconnected' as const),
        readyState: connected ? 1 : 0,
        isConnected: connected,
      };
    },
  };
  return mgr;
}

class MockBullWorker extends EventEmitter {
  public running = true;
  public closeCalls: Array<boolean> = [];
  public readyError: Error | null = null;
  public slowGracefulClose = false;

  async waitUntilReady(): Promise<void> {
    if (this.readyError) {
      throw this.readyError;
    }
    this.emit('ready');
  }

  isRunning(): boolean {
    return this.running;
  }

  async close(force = false): Promise<void> {
    this.closeCalls.push(force);
    if (!force && this.slowGracefulClose) {
      return await new Promise<void>(() => {
        // Deliberately simulate an in-flight job outliving shutdownGraceMs
      });
    }
    this.running = false;
    this.emit('closed');
  }
}

function makeConfig(overrides: Partial<WorkerConfig> = {}): WorkerConfig {
  return {
    nodeEnv: 'test',
    logLevel: 'silent',
    mongodbUri: 'mongodb://mongoUser:SuperSecretMongoPass!@localhost:27017/vibeshield_test',
    mongodbConnectTimeoutMs: 5000,
    redisUrl: 'redis://:SuperSecretRedisPass99!@localhost:6379/0',
    redisConnectTimeoutMs: 5000,
    redisMaxReconnectAttempts: 10,
    concurrency: 2,
    lockDuration: 75_000,
    stalledInterval: 30_000,
    maxStalledCount: 2,
    maxStartedAttempts: 5,
    leaseDurationMs: 60_000,
    shutdownGraceMs: 500,
    queuePrefix: 'vibeshield',
    ...overrides,
  };
}

const VALID_SCAN_ID = '507f1f77bcf86cd799439011';
const TRANSIENT_FAIL_SCAN_ID = '507f1f77bcf86cd799439012';
const PERMANENT_FAIL_SCAN_ID = '507f1f77bcf86cd799439013';

function makeValidPayload(overrides: Partial<ScanQueueJobPayload> = {}): ScanQueueJobPayload {
  return {
    scanId: VALID_SCAN_ID,
    ...overrides,
  };
}

function makeFakeJob(
  data: unknown,
  name = 'scan',
  attemptsMade = 1
): Job<ScanQueueJobPayload, unknown, 'scan'> {
  return {
    id: 'job-1',
    name: name as 'scan',
    data: data as ScanQueueJobPayload,
    attemptsMade,
  } as unknown as Job<ScanQueueJobPayload, unknown, 'scan'>;
}

describe('@vibeshield/security-worker Unit Tests', () => {
  afterEach(() => {
    clearSecurityScanProcessor();
    vi.restoreAllMocks();
  });

  describe('Environment validation & credential redaction', () => {
    it('loads valid worker defaults including MONGODB_URI without HTTP PORT and opens no DB on import', () => {
      expect(isDatabaseConnected()).toBe(false);
      expect(getDatabaseStatus().readyState).toBe(0);

      const cfg = loadWorkerConfig({
        NODE_ENV: 'production',
        MONGODB_URI: 'mongodb+srv://worker:MongoSecret123!@cluster.internal/vibeshield_prod',
        REDIS_URL: 'rediss://default:SecretPass!@redis.internal:6380/0',
      });

      expect(cfg).toEqual({
        nodeEnv: 'production',
        logLevel: 'info',
        mongodbUri: 'mongodb+srv://worker:MongoSecret123!@cluster.internal/vibeshield_prod',
        mongodbConnectTimeoutMs: 10_000,
        redisUrl: 'rediss://default:SecretPass!@redis.internal:6380/0',
        redisConnectTimeoutMs: 5000,
        redisMaxReconnectAttempts: 10,
        concurrency: 2,
        lockDuration: 75_000,
        stalledInterval: 30_000,
        maxStalledCount: 2,
        maxStartedAttempts: 5,
        leaseDurationMs: 60_000,
        heartbeatIntervalMs: 20_000,
        shutdownGraceMs: 10_000,
        queuePrefix: 'vibeshield',
        scannerExecutionMode: 'docker',
        scannerTimeoutMs: 180_000,
        scannerMaxOutputBytes: 16_777_216,
        scannerContainerMemory: '2048m',
        scannerContainerCpus: '1.0',
        scannerContainerPidsLimit: 128,
        scannerImages: {
          semgrep: 'returntocorp/semgrep:1.99.0',
          gitleaks: 'zricethezav/gitleaks:v8.21.2',
          trivy: 'aquasec/trivy:0.58.1',
          osv: 'ghcr.io/google/osv-scanner:v1.9.1',
        },
        scannerSemgrepRuleset: '/semgrep-rules',
        enabledScanners: ['semgrep', 'gitleaks', 'trivy', 'osv'],
      });
    });

    it('rejects missing/invalid MONGODB_URI, REDIS_URL, or worker limits without exposing secrets', () => {
      expect(() =>
        loadWorkerConfig({ NODE_ENV: 'test', REDIS_URL: 'redis://localhost:6379' })
      ).toThrowError(EnvValidationError);

      let caughtMessage = '';
      try {
        loadWorkerConfig({
          MONGODB_URI: 'http://worker:MongoRawSecret99!@badmongo:27017/db',
          REDIS_URL: 'http://admin:SuperSecretUrlPass!@badhost:6379',
          WORKER_CONCURRENCY: '999',
        });
      } catch (err) {
        caughtMessage = err instanceof Error ? err.message : String(err);
      }
      expect(caughtMessage).not.toContain('SuperSecretUrlPass!');
      expect(caughtMessage).not.toContain('MongoRawSecret99!');
      expect(caughtMessage).toContain('MONGODB_URI');
      expect(caughtMessage).toContain('REDIS_URL');
      expect(caughtMessage).toContain('WORKER_CONCURRENCY');

      expect(() =>
        loadWorkerConfig({
          MONGODB_URI: 'mongodb://localhost:27017/vibeshield',
          REDIS_URL: 'redis://localhost:6379',
          QUEUE_PREFIX: 'bad:prefix',
        })
      ).toThrowError(EnvValidationError);
    });

    it('redacts Redis URLs and passwords in worker logs and filters below LOG_LEVEL', () => {
      const logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
      const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);

      const logger = createWorkerLogger('warn', ['MySecretPwd123!']);
      logger.info('Should be suppressed at warn level');
      logger.error('Connection failed for redis://admin:MySecretPwd123!@cache.internal:6379', {
        reason: new Error('AUTH MySecretPwd123! rejected'),
      });

      expect(logSpy).not.toHaveBeenCalled();
      expect(errSpy).toHaveBeenCalledTimes(1);
      const logged = String(errSpy.mock.calls[0]?.[0] ?? '');
      expect(logged).not.toContain('MySecretPwd123!');
      expect(logged).not.toContain('cache.internal');
      expect(logged).toContain('[REDACTED_REDIS_URL]');
    });
  });

  describe('Processor registration & strict payload validation boundaries', () => {
    it('fails fast with NO_PROCESSOR_REGISTERED before touching Redis if no processor is registered', async () => {
      expect(hasSecurityScanProcessor()).toBe(false);
      const factorySpy = vi.fn();

      const runtime = createSecurityWorkerRuntime({
        config: makeConfig(),
        workerFactory: factorySpy,
      });

      await expect(runtime.start()).rejects.toMatchObject({
        name: 'SecurityWorkerError',
        code: 'NO_PROCESSOR_REGISTERED',
      });
      expect(factorySpy).not.toHaveBeenCalled();
      expect(runtime.isReady()).toBe(false);
      expect(runtime.getStatus().state).toBe('not_initialized');
    });

    it('rejects non-function registrations cleanly', () => {
      expect(() =>
        registerSecurityScanProcessor(null as unknown as () => Promise<void>)
      ).toThrowError(SecurityWorkerError);
    });

    it('wraps permanent payload/name errors in UnrecoverableError while preserving transient errors for retry', async () => {
      const innerSpy = vi.fn(async (payload: ScanQueueJobPayload) => {
        if (payload.scanId === TRANSIENT_FAIL_SCAN_ID) {
          throw new Error('Temporary upstream timeout');
        }
        if (payload.scanId === PERMANENT_FAIL_SCAN_ID) {
          throw new UnrecoverableError('Repository archived permanently');
        }
        return payload.scanId;
      });

      const wrapped = buildValidatedScanProcessor(innerSpy, ['TopSecretPass!']);

      // Unsupported job name -> UnrecoverableError
      await expect(wrapped(makeFakeJob(makeValidPayload(), 'other-job'))).rejects.toThrowError(
        UnrecoverableError
      );
      expect(innerSpy).not.toHaveBeenCalled();

      // Unknown extra fields or credential-bearing payload -> UnrecoverableError (never retried)
      await expect(
        wrapped(
          makeFakeJob({
            ...makeValidPayload(),
            organizationId: '507f1f77bcf86cd799439099',
          })
        )
      ).rejects.toThrowError(UnrecoverableError);
      await expect(
        wrapped(
          makeFakeJob({
            ...makeValidPayload(),
            accessToken: 'ghp_secret_never_allowed',
          })
        )
      ).rejects.toThrowError(UnrecoverableError);
      expect(innerSpy).not.toHaveBeenCalled();

      // Valid payload + transient error -> standard Error (retryable by BullMQ)
      const transientErr = await wrapped(
        makeFakeJob(makeValidPayload({ scanId: TRANSIENT_FAIL_SCAN_ID }))
      ).catch((e: unknown) => e);
      expect(transientErr).toBeInstanceOf(Error);
      expect(transientErr).not.toBeInstanceOf(UnrecoverableError);

      // Valid payload + explicit UnrecoverableError -> UnrecoverableError
      await expect(
        wrapped(makeFakeJob(makeValidPayload({ scanId: PERMANENT_FAIL_SCAN_ID })))
      ).rejects.toThrowError(UnrecoverableError);

      // Valid payload -> passes validated payload directly to processor
      await expect(wrapped(makeFakeJob(makeValidPayload()))).resolves.toBe(VALID_SCAN_ID);
    });
  });

  describe('Lifecycle, events, duplicate init guard, and bounded graceful shutdown', () => {
    it('tracks readiness transitions, prevents duplicate startup, logs safe job events, and deduplicates shutdown', async () => {
      const mockWorker = new MockBullWorker();
      const recordedEvents: string[] = [];
      const logger = {
        info: (msg: string) => recordedEvents.push(`INFO:${msg}`),
        warn: (msg: string) => recordedEvents.push(`WARN:${msg}`),
        error: (msg: string) => recordedEvents.push(`ERROR:${msg}`),
      };

      const registeredProcessor = vi.fn(async () => undefined);
      registerSecurityScanProcessor(registeredProcessor);

      const mockDb = createMockDbManager();
      let capturedProcessor: Processor<ScanQueueJobPayload, unknown, 'scan'> | null = null;
      const runtime = createSecurityWorkerRuntime({
        config: makeConfig(),
        logger,
        databaseManager: mockDb,
        workerFactory: (proc, opts) => {
          expect(mockDb.isConnected()).toBe(true);
          capturedProcessor = proc;
          expect(opts.concurrency).toBe(2);
          expect(opts.lockDuration).toBe(75_000);
          expect(opts.stalledInterval).toBe(30_000);
          expect(opts.maxStalledCount).toBe(2);
          expect(opts.maxStartedAttempts).toBe(5);
          return {
            name: QUEUE_NAMES.SCAN_JOBS,
            worker: mockWorker as unknown as ManagedWorkerHandle['worker'],
            concurrency: opts.concurrency ?? 2,
            close: (force?: boolean) => mockWorker.close(force),
          };
        },
      });

      await runtime.start();
      expect(mockDb.connectCalls).toBe(1);
      expect(runtime.isReady()).toBe(true);
      expect(runtime.getStatus()).toEqual({
        queueName: QUEUE_NAMES.SCAN_JOBS,
        state: 'ready',
        isReady: true,
        isRunning: true,
        concurrency: 2,
        database: {
          state: 'connected',
          isConnected: true,
        },
      });

      // Duplicate start must fail cleanly
      await expect(runtime.start()).rejects.toMatchObject({
        code: 'WORKER_ALREADY_INITIALIZED',
      });

      // Execute processor and fire lifecycle events
      const validJob = makeFakeJob(makeValidPayload());
      await capturedProcessor!(validJob);
      expect(registeredProcessor).toHaveBeenCalledTimes(1);

      mockWorker.emit('active', validJob);
      mockWorker.emit('completed', validJob);
      mockWorker.emit('stalled', 'job-1');
      mockWorker.emit(
        'failed',
        validJob,
        new Error('redis://admin:SuperSecretRedisPass99!@localhost:6379 failed')
      );

      expect(
        recordedEvents.some((line) => line.includes('Job stalled') || line.includes('stalled'))
      ).toBe(true);
      expect(recordedEvents.join('\n')).not.toContain('SuperSecretRedisPass99!');

      // Concurrent stop calls deduplicate cleanly and close both worker & MongoDB
      const [stopA, stopB] = await Promise.all([runtime.stop(), runtime.stop()]);
      expect(stopA).toEqual({ timedOut: false });
      expect(stopB).toEqual({ timedOut: false });
      expect(mockWorker.closeCalls).toEqual([false]);
      expect(mockDb.disconnectCalls).toBe(1);
      expect(runtime.isReady()).toBe(false);
      expect(runtime.getStatus().state).toBe('stopped');
      expect(runtime.getStatus().database.isConnected).toBe(false);
    });

    it('forces worker close on grace expiry, cleans up MongoDB on partial startup failures, and redacts DB errors', async () => {
      const slowWorker = new MockBullWorker();
      slowWorker.slowGracefulClose = true;
      const slowDb = createMockDbManager();

      const runtime = createSecurityWorkerRuntime({
        config: makeConfig({ shutdownGraceMs: 25 }),
        processor: async () => undefined,
        databaseManager: slowDb,
        workerFactory: (_proc, opts) => ({
          name: QUEUE_NAMES.SCAN_JOBS,
          worker: slowWorker as unknown as ManagedWorkerHandle['worker'],
          concurrency: opts.concurrency ?? 2,
          close: (force?: boolean) => slowWorker.close(force),
        }),
      });

      await runtime.start();
      const outcome = await runtime.stop();
      expect(outcome).toEqual({ timedOut: true });
      expect(slowWorker.closeCalls).toEqual([false, true]);
      expect(slowDb.disconnectCalls).toBe(1);
      expect(runtime.getStatus().state).toBe('stopped');

      // 1. MongoDB succeeds, then Redis waitUntilReady rejects -> MongoDB must be disconnected cleanly!
      const failingWorker = new MockBullWorker();
      failingWorker.readyError = new Error(
        'ECONNREFUSED redis://user:SuperSecretRedisPass99!@redis.internal:6379'
      );
      const partialDb = createMockDbManager();

      const partialFailRuntime = createSecurityWorkerRuntime({
        config: makeConfig(),
        processor: async () => undefined,
        databaseManager: partialDb,
        workerFactory: (_proc, opts) => ({
          name: QUEUE_NAMES.SCAN_JOBS,
          worker: failingWorker as unknown as ManagedWorkerHandle['worker'],
          concurrency: opts.concurrency ?? 2,
          close: (force?: boolean) => failingWorker.close(force),
        }),
      });

      let startupErr: unknown = null;
      try {
        await partialFailRuntime.start();
      } catch (err) {
        startupErr = err;
      }
      expect(startupErr).toBeInstanceOf(SecurityWorkerError);
      expect((startupErr as SecurityWorkerError).code).toBe('WORKER_STARTUP_FAILED');
      expect((startupErr as Error).message).not.toContain('SuperSecretRedisPass99!');
      expect(failingWorker.closeCalls).toEqual([true]);
      expect(partialDb.connectCalls).toBe(1);
      expect(partialDb.disconnectCalls).toBe(1);
      expect(partialFailRuntime.getStatus().state).toBe('failed');

      // 2. MongoDB connection fails -> Redis worker is never created and error omits Mongo credentials
      const brokenDb = createMockDbManager({
        connectError: new Error(
          'Authentication failed for mongodb://mongoUser:SuperSecretMongoPass!@localhost:27017/vibeshield'
        ),
      });
      const workerFactorySpy = vi.fn();
      const dbFailRuntime = createSecurityWorkerRuntime({
        config: makeConfig(),
        processor: async () => undefined,
        databaseManager: brokenDb,
        workerFactory: workerFactorySpy,
      });

      let dbStartupErr: unknown = null;
      try {
        await dbFailRuntime.start();
      } catch (err) {
        dbStartupErr = err;
      }
      expect(dbStartupErr).toBeInstanceOf(SecurityWorkerError);
      expect((dbStartupErr as SecurityWorkerError).code).toBe('WORKER_STARTUP_FAILED');
      expect((dbStartupErr as Error).message).not.toContain('SuperSecretMongoPass!');
      expect(workerFactorySpy).not.toHaveBeenCalled();
    });

    it('aborts startSecurityWorkerHost when invoked without a registered processor', async () => {
      await expect(
        startSecurityWorkerHost({
          rawEnv: {
            NODE_ENV: 'test',
            LOG_LEVEL: 'silent',
            MONGODB_URI: 'mongodb://localhost:27017/vibeshield_test',
            REDIS_URL: 'redis://localhost:6379',
          },
          databaseManager: createMockDbManager(),
        })
      ).rejects.toMatchObject({
        code: 'NO_PROCESSOR_REGISTERED',
      });
    });

    it('redacts secrets and strips ANSI escapes and newlines in worker logger messages', () => {
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      const logger = createWorkerLogger('error', ['explicitWorkerSecret999']);

      logger.error(
        '\x1b[31mFailed\x1b[0m\n[FORGED_LINE] postgres://u:p(ss)@db:5432/app whsec_synthHookSecret123 ghp_\x1b[31msynthWorkerCsi123456 ghp_\x1b]8;;https://evil.test\x07\x1b]8;;\x07synthWorkerOsc123456 explicitWorkerSecret999',
        {
          detail: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.synthJwtSig222',
        }
      );

      expect(errorSpy).toHaveBeenCalledTimes(1);
      const logged = String(errorSpy.mock.calls[0]?.[0]);
      expect(logged).not.toContain('\n');
      expect(logged).not.toContain('\x1b');
      expect(logged).not.toContain('p(ss)');
      expect(logged).not.toContain('whsec_synthHookSecret123');
      expect(logged).not.toContain('synthWorkerCsi123456');
      expect(logged).not.toContain('synthWorkerOsc123456');
      expect(logged).not.toContain('explicitWorkerSecret999');
      expect(logged).not.toContain('synthJwtSig222');

      logger.error(
        'customlabel\x1b[31mghp_1234567890abcdef hdr\x1b[31mBearer secret_tok123 conn\x1b[31mAccountKey=supersecretkey123'
      );
      expect(errorSpy).toHaveBeenCalledTimes(2);
      const loggedFusion = String(errorSpy.mock.calls[1]?.[0]);
      expect(loggedFusion).not.toContain('1234567890abcdef');
      expect(loggedFusion).not.toContain('secret_tok123');
      expect(loggedFusion).not.toContain('supersecretkey123');
    });

    it('rejects .env.example placeholder INTERNAL_WORKER_AUTH_SECRET in production', () => {
      const placeholderSecret = 'replace_with_dedicated_32_plus_char_internal_worker_auth_secret';
      let caught: unknown;
      try {
        loadWorkerConfig({
          NODE_ENV: 'production',
          MONGODB_URI: 'mongodb://mongodb:27017/vibeshield?replicaSet=rs0',
          REDIS_URL: 'redis://redis:6379',
          INTERNAL_API_BASE_URL: 'http://api:4001',
          INTERNAL_WORKER_AUTH_SECRET: placeholderSecret,
        });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(EnvValidationError);
      expect((caught as EnvValidationError).message).not.toContain(placeholderSecret);
    });
  });
});
