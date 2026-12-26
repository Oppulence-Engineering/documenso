#!/usr/bin/env node
/**
 * AGPL-3.0 boundary guard.
 *
 * Fails if any tracked or workspace file introduces upstream's commercial
 * `packages/ee/` tree, imports/declares `@documenso/ee`, or carries a
 * `Documenso Commercial License` header.
 *
 * Usage:
 *   node scripts/check-agpl-boundary.mjs [--root <dir>]
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const SELF_ALLOWLIST = new Set([
  'scripts/check-agpl-boundary.mjs',
  'scripts/__tests__/check-agpl-boundary.test.mjs',
  'packages/app-tests/e2e/security-drills/agpl-boundary.spec.ts',
]);

const DOC_ONLY_PREFIXES = ['docs/', 'README.md'];

const COMMERCIAL_LICENSE_PATTERN = /Documenso Commercial License/i;
const EE_PACKAGE_PATTERN = /@documenso\/ee(?:\/|['"`\s,;)\]}]|$)/;

const parseRootArg = (argv) => {
  const rootIndex = argv.indexOf('--root');
  if (rootIndex !== -1 && argv[rootIndex + 1]) {
    return path.resolve(argv[rootIndex + 1]);
  }
  return path.resolve(import.meta.dirname, '..');
};

const listFilesRecursive = (dir, baseDir, acc = []) => {
  const entries = fs.readdirSync(dir, { withFileTypes: true });

  for (const entry of entries) {
    if (entry.name === '.git' || entry.name === 'node_modules') {
      continue;
    }

    const fullPath = path.join(dir, entry.name);
    const relPath = path.relative(baseDir, fullPath).split(path.sep).join('/');

    if (entry.isDirectory()) {
      listFilesRecursive(fullPath, baseDir, acc);
    } else if (entry.isFile()) {
      acc.push(relPath);
    }
  }

  return acc;
};

const listWorkspaceFiles = (rootDir) => {
  const hasGit = fs.existsSync(path.join(rootDir, '.git'));

  if (hasGit) {
    try {
      const tracked = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], {
        cwd: rootDir,
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
      });

      return tracked
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean);
    } catch {
      // Fall back to filesystem traversal when git is unavailable.
    }
  }

  return listFilesRecursive(rootDir, rootDir);
};

const isDocOnlyPath = (relPath) => DOC_ONLY_PREFIXES.some((prefix) => relPath === prefix || relPath.startsWith(prefix));

const isBinaryFile = (buffer) => {
  const sampleLength = Math.min(buffer.length, 4096);
  for (let i = 0; i < sampleLength; i += 1) {
    if (buffer[i] === 0) {
      return true;
    }
  }
  return false;
};

export const checkAgplBoundary = (rootDir) => {
  const files = listWorkspaceFiles(rootDir);
  const violations = [];

  for (const relPath of files) {
    if (relPath === 'packages/ee' || relPath.startsWith('packages/ee/')) {
      violations.push({
        file: relPath,
        reason: 'Forbidden commercial directory packages/ee/ is present',
      });
      continue;
    }

    if (SELF_ALLOWLIST.has(relPath) || isDocOnlyPath(relPath)) {
      continue;
    }

    const fullPath = path.join(rootDir, relPath);
    if (!fs.existsSync(fullPath)) {
      continue;
    }

    const stats = fs.statSync(fullPath);
    if (!stats.isFile()) {
      continue;
    }

    const raw = fs.readFileSync(fullPath);
    if (isBinaryFile(raw)) {
      continue;
    }

    const text = raw.toString('utf8');

    if (COMMERCIAL_LICENSE_PATTERN.test(text)) {
      violations.push({
        file: relPath,
        reason: 'Contains forbidden "Documenso Commercial License" header',
      });
    }

    if (EE_PACKAGE_PATTERN.test(text)) {
      violations.push({
        file: relPath,
        reason: 'References forbidden "@documenso/ee" package',
      });
    }
  }

  return violations;
};

if (import.meta.url === `file://${process.argv[1]}`) {
  const rootDir = parseRootArg(process.argv.slice(2));
  const violations = checkAgplBoundary(rootDir);

  if (violations.length > 0) {
    console.error('AGPL-3.0 boundary check failed:');
    for (const violation of violations) {
      console.error(`  - ${violation.file}: ${violation.reason}`);
    }
    process.exit(1);
  }

  console.log('AGPL-3.0 boundary check passed: no packages/ee, @documenso/ee, or commercial license headers found.');
}
