import Module from 'node:module';

// Stub Lingui compile-time macros so `tsx` can load `openApiDocument` directly in CI
// without running a full Vite/Babel build.
const originalLoad = Module._load;
Module._load = function patchedLoad(request, parent, isMain) {
  if (request === '@lingui/core/macro') {
    const tagFn = (strings, ...values) => {
      if (typeof strings === 'string') {
        return { id: strings, message: strings };
      }

      if (strings && typeof strings === 'object' && !Array.isArray(strings)) {
        return strings;
      }

      const raw = Array.isArray(strings)
        ? strings.reduce((acc, part, idx) => acc + part + (values[idx] ?? ''), '')
        : '';

      return { id: raw, message: raw };
    };

    return {
      msg: tagFn,
      t: tagFn,
      defineMessage: (descriptor) => descriptor,
      plural: tagFn,
      select: tagFn,
      selectOrdinal: tagFn,
    };
  }

  return originalLoad.call(this, request, parent, isMain);
};

const { openApiDocument } = await import('../packages/trpc/server/open-api.ts');

const fail = (message) => {
  console.error(`[verify-openapi-v2] FAIL: ${message}`);
  process.exit(1);
};

if (!openApiDocument || typeof openApiDocument !== 'object') {
  fail('openApiDocument failed to build');
}

if (!String(openApiDocument.openapi ?? '').startsWith('3.')) {
  fail(`Expected OpenAPI 3.x document, received "${openApiDocument.openapi}"`);
}

const paths = Object.keys(openApiDocument.paths ?? {});

if (paths.length < 20) {
  fail(`Expected >= 20 OpenAPI paths, found ${paths.length}`);
}

const requiredPaths = ['/envelope/create', '/envelope/field/create-many', '/envelope/distribute', '/verify/{sha256}'];

for (const requiredPath of requiredPaths) {
  if (!paths.includes(requiredPath)) {
    fail(`Missing required OpenAPI v2 path: ${requiredPath}`);
  }
}

const description = openApiDocument.info?.description ?? '';

for (const keyword of ['Idempotency-Key', 'whsec_', 'sealProof', 'normalized_0_1']) {
  if (!description.includes(keyword)) {
    fail(`OpenAPI description is missing Wave 0-1 documentation keyword: ${keyword}`);
  }
}

const serialized = JSON.stringify(openApiDocument);
const serializedBytes = Buffer.byteLength(serialized, 'utf8');
const forbiddenPkg = ['packages', 'ee'].join('/');
const forbiddenScope = ['@documenso', 'ee'].join('/');

if (serialized.includes(forbiddenPkg) || serialized.includes(forbiddenScope)) {
  fail('OpenAPI specification references removed commercial package');
}

if (!openApiDocument.components?.schemas?.FieldConditionRule) {
  fail('Expected hoisted components.schemas.FieldConditionRule schema');
}

if (serializedBytes > 2_000_000) {
  fail(`OpenAPI specification exceeds 2 MB size budget (${(serializedBytes / 1024).toFixed(1)} KB)`);
}

console.log(
  `[verify-openapi-v2] PASS: OpenAPI ${openApiDocument.openapi} verified with ${paths.length} paths (${(serializedBytes / 1024).toFixed(1)} KB).`,
);
