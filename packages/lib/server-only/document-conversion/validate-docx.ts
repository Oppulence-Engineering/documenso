import { AppError } from '@documenso/lib/errors/app-error';
import { Unzip, UnzipInflate, unzipSync } from 'fflate';

const MAX_ENTRIES = 1024;
const MAX_EXPANDED_BYTES = 50 * 1024 * 1024;

const invalidDocx = () =>
  new AppError('CONVERSION_INVALID_DOCX', {
    message: 'Invalid or oversized DOCX package',
    userMessage: 'Upload a valid Word document without macros or embedded objects.',
    statusCode: 422,
  });

export const assertValidDocx = (buffer: Buffer, maxExpandedBytes = MAX_EXPANDED_BYTES) => {
  try {
    if (buffer.readUInt32LE(0) !== 0x04034b50) {
      throw invalidDocx();
    }

    const expected = new Map<string, number>();
    let remaining = maxExpandedBytes;

    // Read the central directory without allocating untrusted decompressed lengths.
    unzipSync(buffer, {
      filter: ({ name, originalSize, compression }) => {
        remaining -= originalSize;

        if (
          remaining < 0 ||
          !Number.isSafeInteger(originalSize) ||
          originalSize < 0 ||
          ![0, 8].includes(compression) ||
          expected.size >= MAX_ENTRIES ||
          expected.has(name) ||
          name.length > 512 ||
          /(^\/|\\|(^|\/)\.\.(\/|$)|vbaProject\.bin$|^word\/embeddings\/)/i.test(name)
        ) {
          throw invalidDocx();
        }

        expected.set(name, originalSize);
        return false;
      },
    });

    if (!expected.get('[Content_Types].xml') || !expected.get('word/document.xml')) {
      throw invalidDocx();
    }

    // Verify actual expansion against the directory before passing the original bytes to LibreOffice.
    const archive = new Unzip((file) => {
      const size = expected.get(file.name);

      if (size === undefined) {
        throw invalidDocx();
      }

      let bytes = 0;
      let prefix = '';

      file.ondata = (error, chunk, final) => {
        if (error) {
          throw invalidDocx();
        }

        bytes += chunk.length;
        if (bytes > size) {
          throw invalidDocx();
        }

        if ((file.name === 'word/document.xml' || file.name === '[Content_Types].xml') && prefix.length < 4096) {
          prefix += Buffer.from(chunk.subarray(0, 4096)).toString('utf8');
        }

        if (final) {
          if (
            bytes !== size ||
            (file.name === '[Content_Types].xml' && !/<(?:\w+:)?Types[\s>]/.test(prefix)) ||
            (file.name === 'word/document.xml' && !/<(?:\w+:)?document[\s>]/.test(prefix))
          ) {
            throw invalidDocx();
          }

          expected.delete(file.name);
        }
      };
      file.start();
    });
    archive.register(UnzipInflate);

    for (let offset = 0; offset < buffer.length; offset += 4096) {
      archive.push(buffer.subarray(offset, offset + 4096), offset + 4096 >= buffer.length);
    }

    if (expected.size !== 0) {
      throw invalidDocx();
    }
  } catch {
    throw invalidDocx();
  }
};
