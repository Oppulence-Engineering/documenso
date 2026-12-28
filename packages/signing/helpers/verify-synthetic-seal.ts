import { execFile } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';

const execute = promisify(execFile);

type SyntheticSeal = {
  bytes: Uint8Array;
  expected: string;
  signerCA: string;
  tsaCA: string;
};

// Only the one-page PDF produced in this process. The second revision timestamps
// the first, and libpdf may append a final validation-data dictionary.
export const verifySyntheticSeal = async ({ bytes, expected, signerCA, tsaCA }: SyntheticSeal) => {
  const pdf = Buffer.from(bytes);
  const ranges = Array.from(pdf.toString('latin1').matchAll(/\/ByteRange\s*\[\s*0\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g));
  if (ranges.length !== 2) {
    throw new AppError(AppErrorCode.INVALID_REQUEST);
  }

  const cwd = await mkdtemp(join(tmpdir(), 'signing-check-'));
  const env: NodeJS.ProcessEnv = Object.create(null);
  env.PATH = process.env.PATH;
  env.LANG = 'C';
  env.HOME = cwd;
  const options = { cwd, timeout: 15_000, env };
  const save = async (file: string, data: string | Buffer) => writeFile(join(cwd, file), data, { mode: 0o600 });

  try {
    let previousEnd = 0;
    for (const [index, range] of ranges.entries()) {
      const [start, end, length] = range.slice(1).map(Number);
      const contents = pdf.toString('latin1', start, end);
      if (start <= previousEnd || end + length > pdf.length || !/^<(?:[a-fA-F0-9]{2})+>$/.test(contents)) {
        throw new AppError(AppErrorCode.INVALID_REQUEST);
      }

      await save(`${index}.der`, Buffer.from(contents.slice(1, -1), 'hex'));
      await save(`${index}.bin`, Buffer.concat([pdf.subarray(0, start), pdf.subarray(end, end + length)]));
      previousEnd = end + length;
      // pdfsig does not understand the RFC 3161 revision. OpenSSL checks that separately.
      if (index === 0) {
        await save('signed.pdf', pdf.subarray(0, previousEnd));
      }
    }

    await save('signer-ca.pem', signerCA);
    await save('tsa-ca.pem', tsaCA);
    await mkdir(join(cwd, 'empty-ca'));

    await execute('certutil', ['-N', '-d', 'sql:.', '--empty-password'], options);
    const { stdout } = await execute('pdfsig', ['-nssdir', 'sql:.', '-nocert', 'signed.pdf'], options);
    if (!/^\s*-\s*Signature Validation: Signature is Valid\.\s*$/m.test(stdout)) {
      throw new AppError(AppErrorCode.INVALID_REQUEST);
    }

    await execute(
      'openssl',
      [
        'cms',
        '-verify',
        '-binary',
        '-inform',
        'DER',
        '-in',
        '0.der',
        '-content',
        '0.bin',
        '-signer',
        'leaf.pem',
        '-out',
        'verified.bin',
        '-purpose',
        'any',
        '-no-CApath',
        '-no-CAstore',
        '-CAfile',
        'signer-ca.pem',
      ],
      options,
    );
    const leaf = new X509Certificate(await readFile(join(cwd, 'leaf.pem')));
    if (leaf.ca || leaf.fingerprint256.replaceAll(':', '').toLowerCase() !== expected) {
      throw new AppError(AppErrorCode.INVALID_REQUEST);
    }

    await execute(
      'openssl',
      // OpenSSL ts lacks the -no-CApath and -no-CAstore switches supported by cms.
      [
        'ts',
        '-verify',
        '-token_in',
        '-in',
        '1.der',
        '-data',
        '1.bin',
        '-CAfile',
        'tsa-ca.pem',
        '-CApath',
        'empty-ca',
        '-CAstore',
        'tsa-ca.pem',
      ],
      options,
    );
    return stdout.trim();
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
};
