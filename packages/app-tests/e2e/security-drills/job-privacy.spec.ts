import { spawnSync } from 'node:child_process';
import { prisma } from '@documenso/prisma';
import { expect, test } from '@playwright/test';

test('job logs preserve failure events without payloads, handler arguments or exceptions', async () => {
  for (const redact of [false, true]) {
    const job = await prisma.backgroundJob.create({
      data: {
        jobId: 'privacy-check',
        name: 'privacy-check',
        version: '1',
        maxRetries: 0,
      },
    });

    const result = spawnSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        '-e',
        `const { Hono } = require('hono');
         const { sign } = require('@documenso/lib/server-only/crypto/sign');
         const { LocalJobProvider } = require('@documenso/lib/jobs/client/local');
         const provider = LocalJobProvider.getInstance();
         const options = { name: 'privacy-check', payload: { text: 'CANARY_PAYLOAD' } };
         provider.defineJob({
           id: options.name, name: options.name, version: '1', trigger: { name: options.name },
           handler: async ({ io }) => {
             for (const log of Object.values(io.logger)) log('CANARY_MESSAGE', { token: 'CANARY_ARGUMENT' });
             throw new Error('CANARY_EXCEPTION');
           },
         });
         new Hono().post('/', provider.getApiHandler()).request('/', {
           method: 'POST',
           headers: { 'x-job-id': process.argv[1], 'x-job-signature': sign(options) },
           body: JSON.stringify(options),
         }).then(response => { if (response.status !== 500) process.exitCode = 1; });`,
        job.id,
      ],
      {
        encoding: 'utf8',
        timeout: 15000,
        env: { ...process.env, NEXT_PRIVATE_REDACT_REQUEST_LOGS: String(redact) },
      },
    );

    expect(result.status).toBe(0);
    const output = result.stdout + result.stderr;

    if (redact) {
      expect(output).toContain('[JOBS]: Triggering job');
      expect(output).toContain('[JOBS]: Handler error');
      expect(output).toContain('[JOBS]: Job failed');
      expect(output).not.toContain('CANARY');
      expect(output).not.toContain(job.id);
      expect(output).not.toContain('privacy-check');
    } else {
      expect(output).toContain('CANARY_PAYLOAD');
      expect(output).toContain('CANARY_ARGUMENT');
      expect(output).toContain('CANARY_EXCEPTION');
    }
  }
});
