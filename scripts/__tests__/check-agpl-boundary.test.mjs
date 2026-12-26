import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

const scriptPath = path.resolve(import.meta.dirname, '../check-agpl-boundary.mjs');

const runGuard = (rootDir) => {
  try {
    const stdout = execFileSync('node', [scriptPath, '--root', rootDir], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { exitCode: 0, output: stdout };
  } catch (error) {
    return {
      exitCode: error.status ?? 1,
      output: `${error.stdout ?? ''}${error.stderr ?? ''}`,
    };
  }
};

test('passes on a clean AGPL workspace', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agpl-guard-clean-'));
  fs.mkdirSync(path.join(tmp, 'packages/lib'), { recursive: true });
  fs.writeFileSync(path.join(tmp, 'packages/lib/index.ts'), 'export const ok = true;\n');

  const result = runGuard(tmp);
  assert.equal(result.exitCode, 0);
});

test('fails when packages/ee/ is introduced', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agpl-guard-ee-dir-'));
  fs.mkdirSync(path.join(tmp, 'packages/ee'), { recursive: true });
  fs.writeFileSync(path.join(tmp, 'packages/ee/test.ts'), 'export const enterprise = true;\n');

  const result = runGuard(tmp);
  assert.notEqual(result.exitCode, 0);
  assert.match(result.output, /packages\/ee\/test\.ts/);
});

test('fails when a file imports @documenso/ee', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agpl-guard-ee-import-'));
  fs.mkdirSync(path.join(tmp, 'apps/remix'), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, 'apps/remix/leak.ts'),
    "import { something } from '@documenso/ee/billing';\nexport const x = something;\n",
  );

  const result = runGuard(tmp);
  assert.notEqual(result.exitCode, 0);
  assert.match(result.output, /@documenso\/ee/);
});

test('fails when a file contains Documenso Commercial License header', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agpl-guard-commercial-'));
  fs.mkdirSync(path.join(tmp, 'packages/lib'), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, 'packages/lib/commercial.ts'),
    '// Licensed under the Documenso Commercial License\nexport const paid = true;\n',
  );

  const result = runGuard(tmp);
  assert.notEqual(result.exitCode, 0);
  assert.match(result.output, /Documenso Commercial License/);
});
