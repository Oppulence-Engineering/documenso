#!/usr/bin/env node
/**
 * Generates strongly typed OpenAPI 3.0.3 path definitions and runtime manifest
 * for `@solomonai/documenso-sdk` directly from `packages/trpc/server/open-api.ts`.
 *
 * Usage:
 *   npx tsx scripts/generate-sdk-openapi.mjs
 */
import fs from 'node:fs';
import Module from 'node:module';
import path from 'node:path';

// Stub Lingui compile-time macros so `tsx` can load `openApiDocument` directly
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

const SDK_GENERATED_DIR = path.resolve(import.meta.dirname, '../packages/sdk/src/generated');
fs.mkdirSync(SDK_GENERATED_DIR, { recursive: true });

const sanitizeTypeName = (name) => {
  const cleaned = name.replace(/[^A-Za-z0-9_]/g, '_');
  return /^[0-9]/.test(cleaned) ? `_${cleaned}` : cleaned;
};

const quoteProp = (key) => {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? key : JSON.stringify(key);
};

const schemaToTs = (schema, depth = 0) => {
  if (!schema || typeof schema !== 'object') {
    return 'unknown';
  }

  if (depth > 14) {
    return 'unknown';
  }

  if (typeof schema.$ref === 'string') {
    const refPrefix = '#/components/schemas/';
    if (schema.$ref.startsWith(refPrefix)) {
      const refName = sanitizeTypeName(schema.$ref.slice(refPrefix.length));
      return `OpenApiComponents['${refName}']`;
    }
    return 'unknown';
  }

  const wrapNullable = (tsType) => {
    if (schema.nullable === true && !tsType.includes('null')) {
      return `(${tsType} | null)`;
    }
    return tsType;
  };

  if (Array.isArray(schema.oneOf) && schema.oneOf.length > 0) {
    return wrapNullable(`(${schema.oneOf.map((s) => schemaToTs(s, depth + 1)).join(' | ')})`);
  }

  if (Array.isArray(schema.anyOf) && schema.anyOf.length > 0) {
    return wrapNullable(`(${schema.anyOf.map((s) => schemaToTs(s, depth + 1)).join(' | ')})`);
  }

  if (Array.isArray(schema.allOf) && schema.allOf.length > 0) {
    return wrapNullable(`(${schema.allOf.map((s) => schemaToTs(s, depth + 1)).join(' & ')})`);
  }

  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return wrapNullable(`(${schema.enum.map((v) => JSON.stringify(v)).join(' | ')})`);
  }

  if (Array.isArray(schema.type)) {
    const union = schema.type.map((t) => schemaToTs({ ...schema, type: t }, depth + 1)).join(' | ');
    return wrapNullable(`(${union})`);
  }

  if (schema.type === 'string') {
    return wrapNullable('string');
  }

  if (schema.type === 'number' || schema.type === 'integer') {
    return wrapNullable('number');
  }

  if (schema.type === 'boolean') {
    return wrapNullable('boolean');
  }

  if (schema.type === 'null') {
    return 'null';
  }

  if (schema.type === 'array') {
    const itemType = schemaToTs(schema.items, depth + 1);
    return wrapNullable(`Array<${itemType}>`);
  }

  if (schema.type === 'object' || schema.properties || schema.additionalProperties) {
    const props = schema.properties ?? {};
    const propKeys = Object.keys(props);
    const requiredSet = new Set(Array.isArray(schema.required) ? schema.required : []);

    if (propKeys.length === 0) {
      if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        return wrapNullable(`Record<string, ${schemaToTs(schema.additionalProperties, depth + 1)}>`);
      }
      return wrapNullable('Record<string, unknown>');
    }

    const lines = propKeys.map((key) => {
      const opt = requiredSet.has(key) ? '' : '?';
      return `${quoteProp(key)}${opt}: ${schemaToTs(props[key], depth + 1)}`;
    });

    const baseObj = `{ ${lines.join('; ')} }`;

    if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
      return wrapNullable(`(${baseObj} & Record<string, ${schemaToTs(schema.additionalProperties, depth + 1)}>)`);
    }

    return wrapNullable(baseObj);
  }

  return 'unknown';
};

const extractOperationTypes = (operation) => {
  const parameters = Array.isArray(operation.parameters) ? operation.parameters : [];
  const pathParams = parameters.filter((p) => p && p.in === 'path');
  const queryParams = parameters.filter((p) => p && p.in === 'query');

  const pathType =
    pathParams.length > 0
      ? `{ ${pathParams.map((p) => `${quoteProp(p.name)}${p.required ? '' : '?'}: ${schemaToTs(p.schema)}`).join('; ')} }`
      : 'never';

  const queryType =
    queryParams.length > 0
      ? `{ ${queryParams.map((p) => `${quoteProp(p.name)}${p.required ? '' : '?'}: ${schemaToTs(p.schema)}`).join('; ')} }`
      : 'never';

  let bodyType = 'never';
  let contentType = 'application/json';
  const reqContent = operation.requestBody?.content;

  if (reqContent?.['application/json']?.schema) {
    bodyType = schemaToTs(reqContent['application/json'].schema);
    contentType = 'application/json';
  } else if (reqContent?.['multipart/form-data']?.schema) {
    bodyType = 'FormData';
    contentType = 'multipart/form-data';
  }

  let responseType = 'unknown';
  const responses = operation.responses ?? {};
  const successStatus = Object.keys(responses).find((status) => status.startsWith('2')) ?? '200';
  const successResponse = responses[successStatus];

  if (successResponse?.content?.['application/json']?.schema) {
    responseType = schemaToTs(successResponse.content['application/json'].schema);
  } else if (successResponse?.content?.['application/pdf'] || successResponse?.content?.['application/octet-stream']) {
    responseType = 'ArrayBuffer';
  }

  return {
    pathType,
    queryType,
    bodyType,
    contentType,
    responseType,
    summary: typeof operation.summary === 'string' ? operation.summary : '',
  };
};

const components = openApiDocument.components?.schemas ?? {};
const componentEntries = Object.entries(components).sort(([a], [b]) => a.localeCompare(b));

const pathEntries = Object.entries(openApiDocument.paths ?? {}).sort(([a], [b]) => a.localeCompare(b));

const typesLines = [
  '/* eslint-disable */',
  '// Auto-generated by scripts/generate-sdk-openapi.mjs from packages/trpc/server/open-api.ts.',
  '// Do not edit manually; re-run `npx tsx scripts/generate-sdk-openapi.mjs`.',
  '',
  'export type OpenApiComponents = {',
];

for (const [name, schema] of componentEntries) {
  typesLines.push(`  ${sanitizeTypeName(name)}: ${schemaToTs(schema)};`);
}

typesLines.push('};', '', 'export type DocumensoApiPaths = {');

const manifestOperations = [];

for (const [apiPath, pathItem] of pathEntries) {
  const methods = Object.entries(pathItem ?? {})
    .filter(([method]) => ['get', 'post', 'put', 'patch', 'delete'].includes(method.toLowerCase()))
    .sort(([a], [b]) => a.localeCompare(b));

  if (methods.length === 0) {
    continue;
  }

  typesLines.push(`  ${JSON.stringify(apiPath)}: {`);

  for (const [method, operation] of methods) {
    const upperMethod = method.toUpperCase();
    const op = extractOperationTypes(operation);

    typesLines.push(
      `    ${upperMethod}: { params: ${op.pathType}; query: ${op.queryType}; body: ${op.bodyType}; response: ${op.responseType} };`,
    );

    manifestOperations.push({
      method: upperMethod,
      path: apiPath,
      contentType: op.contentType,
      summary: op.summary,
    });
  }

  typesLines.push('  };');
}

typesLines.push(
  '};',
  '',
  'export type DocumensoApiPath = keyof DocumensoApiPaths;',
  'export type DocumensoApiMethodForPath<P extends DocumensoApiPath> = keyof DocumensoApiPaths[P] & string;',
  '',
);

const manifestLines = [
  '/* eslint-disable */',
  '// Auto-generated by scripts/generate-sdk-openapi.mjs from packages/trpc/server/open-api.ts.',
  '// Do not edit manually; re-run `npx tsx scripts/generate-sdk-openapi.mjs`.',
  '',
  `export const DOCUMENSO_OPENAPI_VERSION = ${JSON.stringify(openApiDocument.openapi ?? '3.0.3')} as const;`,
  `export const DOCUMENSO_OPENAPI_PATH_COUNT = ${pathEntries.length} as const;`,
  '',
  'export type DocumensoOperationDescriptor = {',
  "  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';",
  '  path: string;',
  '  contentType: string;',
  '  summary: string;',
  '};',
  '',
  `export const DOCUMENSO_OPENAPI_OPERATIONS: readonly DocumensoOperationDescriptor[] = ${JSON.stringify(manifestOperations, null, 2)} as const;`,
  '',
  'export const DOCUMENSO_IDEMPOTENT_MUTATING_PATHS = new Set<string>([',
  "  '/envelope/create',",
  "  '/envelope/compile',",
  "  '/envelope/use',",
  "  '/envelope/batch-use',",
  "  '/envelope/distribute',",
  "  '/envelope/field/create-many',",
  ']);',
  '',
];

fs.writeFileSync(path.join(SDK_GENERATED_DIR, 'openapi-types.ts'), typesLines.join('\n'), 'utf8');
fs.writeFileSync(path.join(SDK_GENERATED_DIR, 'openapi-manifest.ts'), manifestLines.join('\n'), 'utf8');

console.log(
  `[generate-sdk-openapi] Generated ${pathEntries.length} paths (${manifestOperations.length} operations, ${componentEntries.length} component schemas) into packages/sdk/src/generated/`,
);
