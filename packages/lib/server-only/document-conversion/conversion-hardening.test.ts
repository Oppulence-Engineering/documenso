import { PDFDocument } from '@cantoo/pdf-lib';
import { AppError } from '@documenso/lib/errors/app-error';
import { afterEach, describe, expect, it } from 'vitest';

import { checkGotenbergHealth, convertDocxToPdfViaGotenberg, convertHtmlToPdfViaGotenberg } from './gotenberg';
import {
  assertConversionPayloadSize,
  assertHtmlNoSsrfReferences,
  assertValidConvertedPdf,
  isBlockedConversionUrl,
} from './guards';
import { compileTypstToPdf } from './typst';

const createPdfBufferWithPages = async (pageCount: number): Promise<Buffer> => {
  const doc = await PDFDocument.create();

  for (let i = 0; i < pageCount; i += 1) {
    doc.addPage([612, 792]);
  }

  return Buffer.from(await doc.save());
};

const originalConversionUrl = process.env.NEXT_PRIVATE_DOCUMENT_CONVERSION_URL;

afterEach(() => {
  if (originalConversionUrl === undefined) {
    delete process.env.NEXT_PRIVATE_DOCUMENT_CONVERSION_URL;
  } else {
    process.env.NEXT_PRIVATE_DOCUMENT_CONVERSION_URL = originalConversionUrl;
  }
});

describe('Gotenberg 8 PDF conversion hardening & Typst adapter', () => {
  it('blocks SSRF URLs targeting cloud metadata, RFC1918 private IPs, loopback, IPv6 private ranges, and file://', () => {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
      'http://10.0.0.1/internal',
      'http://172.16.10.20:8080/secret',
      'http://192.168.1.50/admin',
      'http://127.0.0.1:5432/',
      'http://localhost:3000/api/health',
      'http://localhost.:3000/api/health',
      'http://metadata.google.internal./computeMetadata/v1/',
      'http://[::1]:3000/',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[64:ff9b::169.254.169.254]/latest/meta-data/',
      'file:///etc/passwd',
      'data:text/html,<script>alert(1)</script>',
      'http://2130706433/',
    ];

    for (const url of blockedUrls) {
      expect(isBlockedConversionUrl(url), `expected blocked: ${url}`).toBe(true);
    }

    expect(isBlockedConversionUrl('https://cdn.example.com/logo.png')).toBe(false);
    expect(isBlockedConversionUrl('data:image/png;base64,iVBORw0KGgo=')).toBe(false);
    expect(isBlockedConversionUrl('./assets/logo.png')).toBe(false);
  });

  it('denies HTML-to-PDF conversion containing SSRF metadata or RFC1918 references with structured 422 error', async () => {
    process.env.NEXT_PRIVATE_DOCUMENT_CONVERSION_URL = 'http://gotenberg.internal:3000';

    let fetchCalled = false;

    const runMetadataAttack = () =>
      convertHtmlToPdfViaGotenberg({
        html: '<html><body><img src="http://169.254.169.254/latest/meta-data/" /></body></html>',
        fetchImpl: async () => {
          fetchCalled = true;
          return new Response(new Uint8Array());
        },
      });

    await expect(runMetadataAttack()).rejects.toMatchObject({
      code: 'CONVERSION_SSRF_BLOCKED',
      statusCode: 422,
    });
    expect(fetchCalled).toBe(false);

    expect(() =>
      assertHtmlNoSsrfReferences('<html><style>@import "http://10.20.30.40/evil.css";</style></html>'),
    ).toThrow(AppError);

    expect(() =>
      assertHtmlNoSsrfReferences('<html><body><script>fetch("http://169.254.169.254")</script></body></html>'),
    ).toThrow(AppError);

    expect(() =>
      assertHtmlNoSsrfReferences('<html><body><img src="&#104;ttp://169.254.169.254/latest/" /></body></html>'),
    ).toThrow(AppError);
  });

  it('rejects oversized payloads with structured 422 error and enforces post-render page count cap', async () => {
    expect(() => assertConversionPayloadSize(1024, 512)).toThrowError(
      expect.objectContaining({
        code: 'CONVERSION_PAYLOAD_TOO_LARGE',
        statusCode: 422,
      }),
    );

    const fivePagePdf = await createPdfBufferWithPages(5);
    await expect(assertValidConvertedPdf(fivePagePdf, 5)).resolves.toEqual({
      pageCount: 5,
    });

    await expect(assertValidConvertedPdf(fivePagePdf, 3)).rejects.toMatchObject({
      code: 'CONVERSION_PAGE_LIMIT_EXCEEDED',
      statusCode: 422,
    });
  });

  it('fails cleanly with HTTP 504 on conversion timeout and forwards PDF/A-2b option on success', async () => {
    process.env.NEXT_PRIVATE_DOCUMENT_CONVERSION_URL = 'http://gotenberg.test:3000';

    await expect(
      convertDocxToPdfViaGotenberg({
        buffer: Buffer.from('PK\x03\x04fake-docx'),
        filename: 'contract.docx',
        timeoutMs: 20,
        fetchImpl: async (_input, init) => {
          return new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              const abortErr = new Error('The operation was aborted');
              abortErr.name = 'AbortError';
              reject(abortErr);
            });
          });
        },
      }),
    ).rejects.toMatchObject({
      code: 'CONVERSION_TIMEOUT',
      statusCode: 504,
    });

    const validPdf = await createPdfBufferWithPages(2);
    let capturedPdfa: FormDataEntryValue | null = null;

    const converted = await convertDocxToPdfViaGotenberg({
      buffer: Buffer.from('PK\x03\x04valid-docx'),
      filename: 'contract.docx',
      pdfa: 'PDF/A-2b',
      fetchImpl: async (_input, init) => {
        if (init?.body instanceof FormData) {
          capturedPdfa = init.body.get('pdfa');
        }
        return new Response(validPdf, {
          status: 200,
        });
      },
    });

    expect(capturedPdfa).toBe('PDF/A-2b');
    expect(converted.subarray(0, 5).toString('ascii')).toBe('%PDF-');
  });

  it('reports Gotenberg health status accurately for unconfigured, healthy, and degraded states', async () => {
    const unconfigured = await checkGotenbergHealth({
      baseUrl: undefined,
    });
    expect(unconfigured).toEqual({
      status: 'unconfigured',
    });

    const healthy = await checkGotenbergHealth({
      baseUrl: 'http://gotenberg.test:3000',
      fetchImpl: async () => new Response('{"status":"up"}', { status: 200 }),
    });
    expect(healthy.status).toBe('ok');

    const degraded = await checkGotenbergHealth({
      baseUrl: 'http://gotenberg.test:3000',
      fetchImpl: async () => new Response('down', { status: 503 }),
    });
    expect(degraded.status).toBe('degraded');
    expect(degraded.detail).toBe('HTTP 503');
  });

  it('gates Typst compiler adapter behind feature flag and blocks path traversal', async () => {
    await expect(
      compileTypstToPdf({
        source: '= Hello',
        enabledOverride: false,
      }),
    ).rejects.toMatchObject({
      code: 'TYPST_NOT_ENABLED',
      statusCode: 403,
    });

    await expect(
      compileTypstToPdf({
        source: '#read("/etc/passwd")',
        enabledOverride: true,
      }),
    ).rejects.toMatchObject({
      code: 'CONVERSION_SSRF_BLOCKED',
      statusCode: 422,
    });

    await expect(
      compileTypstToPdf({
        source: '#import "@preview/cetz:0.3.0": canvas',
        enabledOverride: true,
      }),
    ).rejects.toMatchObject({
      code: 'CONVERSION_SSRF_BLOCKED',
      statusCode: 422,
    });

    const samplePdf = await createPdfBufferWithPages(1);
    const compiled = await compileTypstToPdf({
      source: '= Plugin Architecture\nServices shall include "Exhibit A" and mention the browser plugin.',
      enabledOverride: true,
      executor: async () => samplePdf,
    });
    expect(compiled.subarray(0, 5).toString('ascii')).toBe('%PDF-');

    // Block Typst eval/plugin aliasing (including std.*), dynamic #include, .wasm assets, and fake-raster .png payloads.
    for (const maliciousSource of [
      '#let p = plugin\n#let mod = p("x.wasm")',
      '#let e = std.eval\n#e("1+1")',
      '#let p = std.plugin\n#let m = p(bytes((0, 97, 115, 109)))',
      '#let f = "evil" + ".gif"\n#include f',
    ]) {
      await expect(
        compileTypstToPdf({
          source: maliciousSource,
          enabledOverride: true,
        }),
        `expected blocked Typst: ${maliciousSource}`,
      ).rejects.toMatchObject({
        code: 'CONVERSION_SSRF_BLOCKED',
        statusCode: 422,
      });
    }

    await expect(
      compileTypstToPdf({
        source: '= Hello',
        assets: [{ filename: 'evil.wasm', content: Buffer.from([0x00, 0x61, 0x73, 0x6d]) }],
        enabledOverride: true,
      }),
    ).rejects.toMatchObject({
      code: 'CONVERSION_INVALID_ASSET',
      statusCode: 422,
    });

    await expect(
      compileTypstToPdf({
        source: '#include "payload.png"',
        assets: [{ filename: 'payload.png', content: Buffer.from('#eval("1+1")') }],
        enabledOverride: true,
      }),
    ).rejects.toMatchObject({
      code: 'CONVERSION_INVALID_ASSET',
      statusCode: 422,
    });
  });

  it('allows legitimate HTML query params/data attributes/mailto/escaped tags while blocking advanced SSRF and polyglot bypasses', async () => {
    expect(() =>
      assertHtmlNoSsrfReferences(
        '<html><body><a href="https://example.com/doc?only=1&onboarding=true">View</a><a href="mailto:legal@example.com">Email</a><a href="tel:+15551234567">Call</a><div data-action="sign document" data-onboarding="true">Status: online=true. Do not use &lt;script&gt; tags. See https://example.com/terms&nbsp;today.</div><img srcset="data:image/png;base64,iVBORw0KGgo= 1x, ./logo.png 2x" /></body></html>',
      ),
    ).not.toThrow();

    const bypassPayloads = [
      '<img srcset=/etc/passwd>',
      '<style>body{background:url(/*c*/ "/etc/passwd")}</style>',
      '<style>body{background:url(/*c*/ "http\\3a\r\n//169.254.169.254/")}</style>',
      '<style>body{background:url(/*c*/ "ht\\\rtp://169.254.169.254/")}</style>',
      '<style>body{background:image-set("logo.png" 1x, "/etc/passwd" 2x)}</style>',
      '<style>body{background:image-set("a)b" 1x, "//169.254.169.254/" 2x)}</style>',
      '<div>/*</div><style>body{background:url("http://169.254.169.254/latest/")}</style><div>*/</div>',
      '<style>body{content:"/*";background:url("http://169.254.169.254/latest/");--x:"*/";}</style>',
      '<div style="background:url&lpar;\'//169.254.169.254/latest/\'&rpar;"></div>',
      '<img alt=">" src="missing.png" onerror="window[\'loc\']=\'x\'">',
      '<img src="x"onerror="alert(1)">',
      '<meta name=">" http-equiv="refresh" content=0;url=//169.254.169.254/>',
      '<svg><animate attributeName="href" values="/etc/passwd"/></svg>',
      '<img/onerror=alert(1)>',
    ];

    for (const payload of bypassPayloads) {
      expect(() => assertHtmlNoSsrfReferences(payload), `expected blocked: ${payload}`).toThrow(AppError);
    }

    process.env.NEXT_PRIVATE_DOCUMENT_CONVERSION_URL = 'http://gotenberg.internal:3000';
    const gifPolyglotAsset = {
      filename: 'evil.gif',
      content: Buffer.from('GIF89a{} body { background: url("http://169.254.169.254/latest/meta-data/"); }'),
      mimeType: 'image/gif',
    };

    for (const polyglotHtml of [
      '<html><head><link rel="stylesheet" href="evil.gif"></head><body>hi</body></html>',
      '<html><head><link title=">" rel="stylesheet" href="evil.gif"></head><body>hi</body></html>',
      '<html><head><link rel="style&#115;heet" href="evil.gi&#102;"></head><body>hi</body></html>',
      '<html><head><style>@import url(evil.gif);</style></head><body>hi</body></html>',
      '<html><head><style>@import "evil.gi\\66";</style></head><body>hi</body></html>',
    ]) {
      await expect(
        convertHtmlToPdfViaGotenberg({
          html: polyglotHtml,
          assets: [gifPolyglotAsset],
        }),
        `expected polyglot blocked: ${polyglotHtml}`,
      ).rejects.toMatchObject({
        code: 'CONVERSION_SSRF_BLOCKED',
        statusCode: 422,
      });
    }
  });
});
