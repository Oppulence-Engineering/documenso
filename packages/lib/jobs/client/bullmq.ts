import { createRequire } from 'node:module';
import path from 'node:path';
import { createBullBoard } from '@bull-board/api';
import { BullMQAdapter } from '@bull-board/api/bullMQAdapter';
import { HonoAdapter } from '@bull-board/hono';
import { prisma } from '@documenso/prisma';
import { serveStatic } from '@hono/node-server/serve-static';
import { sha256 } from '@noble/hashes/sha2';
import { BackgroundJobStatus, Prisma } from '@prisma/client';
import type { Job } from 'bullmq';
import { Queue, Worker } from 'bullmq';
import type { Context as HonoContext } from 'hono';
import { Hono } from 'hono';
import IORedis from 'ioredis';

import { env } from '../../utils/env';
import type { JobDefinition, JobRunIO, SimpleTriggerJobOptions } from './_internal/job';
import { createJobLogger, logJob } from './_internal/job-log';
import type { Json } from './_internal/json';
import { BaseJobProvider } from './base';

const QUEUE_NAME = 'documenso-jobs';
const DLQ_QUEUE_NAME = 'documenso-jobs-dlq';
const SIEM_QUEUE_NAME = 'documenso-siem';
const SIEM_DLQ_QUEUE_NAME = 'documenso-siem-dlq';

const DEFAULT_CONCURRENCY = 10;
const SIEM_CONCURRENCY = 2;
const SIEM_JOB_PRIORITY = 10;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_BACKOFF_DELAY = 1000;
const MAX_DLQ_WAITING_JOBS = 10_000;
const PRODUCER_ENQUEUE_TIMEOUT_MS = 5_000;

declare global {
  // eslint-disable-next-line no-var
  var __documenso_bullmq_provider__: BullMQJobProvider | undefined;
}

export class BullMQJobProvider extends BaseJobProvider {
  private _queue: Queue;
  private _dlqQueue: Queue;
  private _siemQueue: Queue;
  private _siemDlqQueue: Queue;
  private _worker: Worker;
  private _siemWorker: Worker;
  private _connection: IORedis;
  private _producerConnection: IORedis;
  private _jobDefinitions: Record<string, JobDefinition> = {};

  private constructor() {
    super();

    const redisUrl = env('NEXT_PRIVATE_REDIS_URL');

    if (!redisUrl) {
      throw new Error('[JOBS]: NEXT_PRIVATE_REDIS_URL is required when using the BullMQ jobs provider');
    }

    const prefix = env('NEXT_PRIVATE_REDIS_PREFIX') || 'documenso';

    // BullMQ requires `maxRetriesPerRequest: null` for blocking Worker commands only.
    // Producers use bounded retries and no offline queue so HTTP paths fail fast on Redis outages.
    this._connection = new IORedis(redisUrl, {
      maxRetriesPerRequest: null,
    });

    this._producerConnection = new IORedis(redisUrl, {
      maxRetriesPerRequest: 3,
      enableOfflineQueue: false,
    });

    this._queue = new Queue(QUEUE_NAME, {
      connection: this._producerConnection,
      prefix,
    });

    this._dlqQueue = new Queue(DLQ_QUEUE_NAME, {
      connection: this._producerConnection,
      prefix,
    });

    this._siemQueue = new Queue(SIEM_QUEUE_NAME, {
      connection: this._producerConnection,
      prefix,
    });

    this._siemDlqQueue = new Queue(SIEM_DLQ_QUEUE_NAME, {
      connection: this._producerConnection,
      prefix,
    });

    // Without a listener BullMQ writes the raw Redis error to stderr.
    for (const queue of [this._queue, this._dlqQueue, this._siemQueue, this._siemDlqQueue]) {
      queue.on('error', (error) => logJob('error', '[JOBS]: Queue error', error));
    }

    const concurrency = Number(env('NEXT_PRIVATE_BULLMQ_CONCURRENCY')) || DEFAULT_CONCURRENCY;

    this._worker = new Worker(
      QUEUE_NAME,
      async (job: Job) => {
        await this.processJob(job, this._dlqQueue);
      },
      {
        connection: this._connection,
        prefix,
        concurrency,
      },
    );

    this._siemWorker = new Worker(
      SIEM_QUEUE_NAME,
      async (job: Job) => {
        await this.processJob(job, this._siemDlqQueue);
      },
      {
        connection: this._connection,
        prefix,
        concurrency: SIEM_CONCURRENCY,
      },
    );

    this._worker.on('failed', (job, error) => {
      logJob('error', '[JOBS]: Job failed', `[JOBS]: Job ${job?.name ?? 'unknown'} failed`, error);
    });

    this._worker.on('error', (error) => {
      logJob('error', '[JOBS]: Worker error', '[JOBS]: Worker error', error);
    });

    this._siemWorker.on('failed', (job, error) => {
      logJob('error', '[SIEM-JOBS]: Job failed', `[SIEM-JOBS]: Job ${job?.name ?? 'unknown'} failed`, error);
    });

    this._siemWorker.on('error', (error) => {
      logJob('error', '[SIEM-JOBS]: Worker error', '[SIEM-JOBS]: Worker error', error);
    });

    logJob(
      'log',
      '[JOBS]: BullMQ provider initialized',
      `[JOBS]: BullMQ provider initialized (concurrency: ${concurrency})`,
    );
  }

  /**
   * Uses globalThis to store the singleton instance so that it's shared across
   * different bundles (e.g. Hono and Vite/React Router) at runtime.
   */
  static getInstance() {
    if (globalThis.__documenso_bullmq_provider__) {
      return globalThis.__documenso_bullmq_provider__;
    }

    const instance = new BullMQJobProvider();

    globalThis.__documenso_bullmq_provider__ = instance;

    return instance;
  }

  public defineJob<N extends string, T>(definition: JobDefinition<N, T>) {
    this._jobDefinitions[definition.id] = {
      ...definition,
      enabled: definition.enabled ?? true,
    };

    if (definition.trigger.cron && definition.enabled !== false) {
      void this._queue
        .upsertJobScheduler(
          definition.id,
          { pattern: definition.trigger.cron },
          {
            name: definition.id,
            data: {
              name: definition.trigger.name,
              payload: {},
            },
            opts: {
              attempts: DEFAULT_MAX_RETRIES,
              backoff: {
                type: 'exponential',
                delay: DEFAULT_BACKOFF_DELAY,
              },
            },
          },
        )
        .then(() => {
          logJob(
            'log',
            '[JOBS]: Registered cron job',
            `[JOBS]: Registered cron job ${definition.id} (${definition.trigger.cron})`,
          );
        })
        .catch((error) => {
          logJob(
            'error',
            '[JOBS]: Failed to register cron job',
            `[JOBS]: Failed to register cron job ${definition.id}`,
            error,
          );
        });
    }
  }

  private async waitForProducerReady(): Promise<void> {
    if (this._producerConnection.status === 'ready') {
      return;
    }

    if (this._producerConnection.status === 'end' || this._producerConnection.status === 'close') {
      throw new Error('[JOBS]: Redis producer connection is closed');
    }

    await new Promise<void>((resolve, reject) => {
      let settled = false;

      const cleanup = () => {
        clearTimeout(timeoutHandle);
        this._producerConnection.off('ready', onReady);
        this._producerConnection.off('error', onError);
        this._producerConnection.off('close', onClose);
      };

      const onReady = () => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        resolve();
      };

      const onError = (error: Error) => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        reject(error);
      };

      const onClose = () => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        reject(new Error('[JOBS]: Redis producer connection closed before becoming ready'));
      };

      const timeoutHandle = setTimeout(() => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        reject(new Error(`[JOBS]: Redis producer connection not ready after ${PRODUCER_ENQUEUE_TIMEOUT_MS}ms`));
      }, PRODUCER_ENQUEUE_TIMEOUT_MS);

      this._producerConnection.once('ready', onReady);
      this._producerConnection.once('error', onError);
      this._producerConnection.once('close', onClose);
    });
  }

  public override async close(): Promise<void> {
    // Drain active worker jobs first so in-flight handlers can still enqueue child jobs
    // or write final-attempt DLQ records before queue handles and Redis connections close.
    await Promise.allSettled([
      this._worker.close().catch((error) => {
        logJob('error', '[JOBS]: Error closing BullMQ worker', '[JOBS]: Error closing BullMQ worker', error);
      }),
      this._siemWorker.close().catch((error) => {
        logJob(
          'error',
          '[SIEM-JOBS]: Error closing SIEM BullMQ worker',
          '[SIEM-JOBS]: Error closing SIEM BullMQ worker',
          error,
        );
      }),
    ]);
    await Promise.allSettled([
      this._queue.close(),
      this._dlqQueue.close(),
      this._siemQueue.close(),
      this._siemDlqQueue.close(),
    ]);
    this._connection.disconnect();
    this._producerConnection.disconnect();
  }

  public async triggerJob(options: SimpleTriggerJobOptions) {
    const eligibleJobs = Object.values(this._jobDefinitions).filter((job) => job.trigger.name === options.name);

    if (eligibleJobs.length === 0) {
      return;
    }

    // Fail fast BEFORE creating BackgroundJob rows or calling _queue.add so a timed-out
    // enqueue cannot sit inside BullMQ's waitUntilReady() and fire retroactively on reconnect.
    await this.waitForProducerReady();

    await Promise.all(
      eligibleJobs.map(async (job) => {
        const backgroundJob = await prisma.backgroundJob.create({
          data: {
            jobId: job.id,
            name: job.name,
            version: job.version,
            // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
            payload: options.payload as Prisma.InputJsonValue,
          },
        });

        let timeoutHandle: ReturnType<typeof setTimeout> | undefined;

        const targetQueue = job.queue === 'siem' ? this._siemQueue : this._queue;

        try {
          await Promise.race([
            targetQueue.add(
              job.id,
              {
                name: options.name,
                payload: options.payload,
                backgroundJobId: backgroundJob.id,
              },
              {
                jobId: options.id,
                ...(job.queue === 'siem' ? { priority: SIEM_JOB_PRIORITY } : {}),
                attempts: job.retry?.maxAttempts ?? DEFAULT_MAX_RETRIES,
                backoff: {
                  type: 'exponential',
                  delay: job.retry?.backoffDelayMs ?? DEFAULT_BACKOFF_DELAY,
                },
              },
            ),
            new Promise<never>((_, reject) => {
              timeoutHandle = setTimeout(() => {
                reject(new Error(`[JOBS]: Timed out enqueueing job ${job.id} after ${PRODUCER_ENQUEUE_TIMEOUT_MS}ms`));
              }, PRODUCER_ENQUEUE_TIMEOUT_MS);
            }),
          ]);
        } catch (error) {
          await prisma.backgroundJob
            .update({
              where: {
                id: backgroundJob.id,
              },
              data: {
                status: BackgroundJobStatus.FAILED,
                completedAt: new Date(),
              },
            })
            .catch(() => null);

          throw error;
        } finally {
          if (timeoutHandle) {
            clearTimeout(timeoutHandle);
          }
        }
      }),
    );
  }

  public override getApiHandler(): (c: HonoContext) => Promise<Response | void> {
    const boardApp = this.createBoardApp();

    return async (c: HonoContext) => {
      const reqPath = new URL(c.req.url).pathname;

      if (!reqPath.startsWith('/api/jobs/board')) {
        return c.text('OK', 200);
      }

      // Auth check — open in dev, admin-only in production.
      if (env('NODE_ENV') !== 'development') {
        const { getOptionalSession } = await import('@documenso/auth/server/lib/utils/get-session');
        const { isAdmin } = await import('../../utils/is-admin');

        const { user } = await getOptionalSession(c);

        if (!user || !isAdmin(user)) {
          return c.text('Unauthorized', 401);
        }
      }

      return boardApp.fetch(c.req.raw);
    };
  }

  private createBoardApp(): Hono {
    const _require = createRequire(import.meta.url);
    const uiPackagePath = path.dirname(_require.resolve('@bull-board/ui/package.json'));

    const serverAdapter = new HonoAdapter(serveStatic);

    createBullBoard({
      queues: [
        new BullMQAdapter(this._queue),
        new BullMQAdapter(this._dlqQueue),
        new BullMQAdapter(this._siemQueue),
        new BullMQAdapter(this._siemDlqQueue),
      ],
      serverAdapter,
      options: { uiBasePath: uiPackagePath },
    });

    serverAdapter.setBasePath('/api/jobs/board');

    const app = new Hono();

    app.route('/api/jobs/board', serverAdapter.registerPlugin());

    return app;
  }

  private async processJob(job: Job, dlqQueue: Queue = this._dlqQueue) {
    const definitionId = job.name;
    const definition = this._jobDefinitions[definitionId];

    if (!definition) {
      logJob('error', '[JOBS]: Unknown job', `[JOBS]: No definition found for job ${definitionId}`);
      throw new Error(`No definition found for job ${definitionId}`);
    }

    if (!definition.enabled) {
      logJob('log', '[JOBS]: Skipping disabled job', `[JOBS]: Skipping disabled job ${definitionId}`);
      return;
    }

    const jobData = job.data as {
      name: string;
      payload: unknown;
      backgroundJobId?: string;
    };

    let payload = jobData.payload;

    if (definition.trigger.schema) {
      const result = definition.trigger.schema.safeParse(payload);

      if (!result.success) {
        logJob(
          'error',
          '[JOBS]: Payload validation failed',
          `[JOBS]: Payload validation failed for ${definitionId}`,
          result.error,
        );
        throw new Error(`Payload validation failed for ${definitionId}`);
      }

      payload = result.data;
    }

    const backgroundJobId = jobData.backgroundJobId;

    if (backgroundJobId) {
      await prisma.backgroundJob
        .update({
          where: {
            id: backgroundJobId,
            status: BackgroundJobStatus.PENDING,
          },
          data: {
            status: BackgroundJobStatus.PROCESSING,
            retried: job.attemptsMade > 0 ? job.attemptsMade : 0,
            lastRetriedAt: job.attemptsMade > 0 ? new Date() : undefined,
          },
        })
        .catch(() => null);
    }

    logJob('log', '[JOBS]: Processing job', `[JOBS]: Processing job ${definitionId} with payload`, payload);

    const maxAttempts = job.opts.attempts ?? definition.retry?.maxAttempts ?? DEFAULT_MAX_RETRIES;
    const currentAttempt = job.attemptsMade + 1;
    const isFinalAttempt = currentAttempt >= maxAttempts;

    try {
      await definition.handler({
        payload,
        io: this.createJobRunIO(backgroundJobId ?? job.id ?? definitionId, {
          current: currentAttempt,
          maxAttempts,
          isFinalAttempt,
        }),
      });

      if (backgroundJobId) {
        await prisma.backgroundJob
          .update({
            where: {
              id: backgroundJobId,
            },
            data: {
              status: BackgroundJobStatus.COMPLETED,
              completedAt: new Date(),
            },
          })
          .catch(() => null);
      }
    } catch (error) {
      if (backgroundJobId) {
        await prisma.backgroundJob
          .update({
            where: {
              id: backgroundJobId,
            },
            data: {
              status: isFinalAttempt ? BackgroundJobStatus.FAILED : BackgroundJobStatus.PENDING,
              completedAt: isFinalAttempt ? new Date() : undefined,
            },
          })
          .catch(() => null);
      }

      if (isFinalAttempt) {
        await dlqQueue
          .add(`${definitionId}:dlq`, {
            originalJobId: job.id,
            backgroundJobId,
            name: jobData.name,
            payload,
            attemptsMade: currentAttempt,
            failedAt: new Date().toISOString(),
            error: error instanceof Error ? error.message : String(error),
          })
          .then(async () => {
            const waitingCount = await dlqQueue.getWaitingCount();
            if (waitingCount > MAX_DLQ_WAITING_JOBS) {
              // Grace 0 trims excess waiting entries immediately even during short bursts.
              await dlqQueue.clean(0, waitingCount - MAX_DLQ_WAITING_JOBS, 'wait');
            }
          })
          .catch(() => null);
      }

      throw error;
    }
  }

  private createJobRunIO(
    jobId: string,
    attempt?: { current: number; maxAttempts: number; isFinalAttempt: boolean },
  ): JobRunIO {
    return {
      attempt,
      runTask: async <T extends void | Json>(cacheKey: string, callback: () => Promise<T>) => {
        const hashedKey = Buffer.from(sha256(cacheKey)).toString('hex');

        let task = await prisma.backgroundJobTask.findFirst({
          where: {
            id: `task-${hashedKey}--${jobId}`,
            jobId,
          },
        });

        if (!task) {
          task = await prisma.backgroundJobTask.create({
            data: {
              id: `task-${hashedKey}--${jobId}`,
              name: cacheKey,
              jobId,
              status: BackgroundJobStatus.PENDING,
            },
          });
        }

        if (task.status === BackgroundJobStatus.COMPLETED) {
          // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
          return task.result as T;
        }

        if (task.retried >= DEFAULT_MAX_RETRIES) {
          throw new Error('Task exceeded retries');
        }

        try {
          const result = await callback();

          await prisma.backgroundJobTask.update({
            where: {
              id: task.id,
              jobId,
            },
            data: {
              status: BackgroundJobStatus.COMPLETED,
              result: result === null ? Prisma.JsonNull : result,
              completedAt: new Date(),
            },
          });

          return result;
        } catch (err) {
          await prisma.backgroundJobTask.update({
            where: {
              id: task.id,
              jobId,
            },
            data: {
              status: BackgroundJobStatus.PENDING,
              retried: {
                increment: 1,
              },
            },
          });

          logJob('log', '[JOBS]: Task failed', `[JOBS:${task.id}] Task failed`, err);

          throw err;
        }
      },
      triggerJob: async (_cacheKey, payload) => await this.triggerJob(payload),
      logger: createJobLogger(jobId),
      // eslint-disable-next-line @typescript-eslint/require-await
      wait: async () => {
        throw new Error('Not implemented');
      },
    };
  }
}
