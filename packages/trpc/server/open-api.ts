import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { generateOpenApiDocument } from 'trpc-to-openapi';

import { appRouter } from './router';

const generatedDocument = generateOpenApiDocument(appRouter, {
  title: 'Oppulence Sign API',
  description: [
    'Welcome to the Oppulence Sign API (AGPL-3.0).',
    '',
    'This API provides multi-tenant document preparation, signing, verification, and workflow automation.',
    '',
    '## Token scopes',
    '',
    '- **TEAM** tokens act inside one team. Tenant headers are ignored.',
    '- **ORGANISATION** tokens act inside one organisation. Pass `x-team-id: <id>` to call team-scoped endpoints for a team in that organisation.',
    '- **INSTANCE** tokens act anywhere. Pass `x-team-id` and/or `x-organisation-id` to target a tenant. Only INSTANCE tokens (or session admins) may call `/admin/*` endpoints.',
    '',
    'Team-scoped endpoints return `400` when an ORGANISATION or INSTANCE token omits `x-team-id`. Cross-tenant references return `403`.',
    '',
    '## Idempotency (`Idempotency-Key`)',
    '',
    'Mutating endpoints (`POST /envelope/create`, `POST /envelope/compile`, `POST /envelope/use`, `POST /envelope/batch-use`, `POST /envelope/distribute`, and `POST /envelope/field/create-many`) honor the optional `Idempotency-Key` HTTP header for 24 hours. Retries with the same key and body replay the original response without duplicating resources; reusing a key with a different payload returns `409 Conflict`.',
    '',
    '## Standard Webhooks V2 (`whsec_`)',
    '',
    'Version 2 webhooks sign every delivery with HMAC-SHA256 using `whsec_<base64>` secrets and headers `webhook-id`, `webhook-timestamp`, and `webhook-signature` (`v1,<base64>`). Supported events include envelope lifecycle events (carrying detached `sealProof` JSON on completion), `envelope.email_bounced`, and synchronous `otp.dispatch` SMS OTP delivery.',
    '',
    '## Normalized Field Coordinates',
    '',
    '`POST /envelope/field/create-many` accepts optional `coordinateSpace: "percent" | "normalized_0_1"` (default `"percent"`).',
  ].join('\n'),
  version: '2.0.0',
  baseUrl: `${NEXT_PUBLIC_WEBAPP_URL()}/api/v2`,
  securitySchemes: {
    apiKey: {
      type: 'apiKey',
      in: 'header',
      name: 'Authorization',
    },
  },
});

const publicVerifyPath = {
  get: {
    operationId: 'verifySealBySha256',
    summary: 'Verify sealed PDF SHA-256 digest',
    description:
      'Unauthenticated, rate-limited public verification endpoint backed by the detached post-seal proof registry. Returns redacted cryptographic seal metadata with zero PII or PDF bytes.',
    tags: ['Verification'],
    security: [],
    parameters: [
      {
        name: 'sha256',
        in: 'path' as const,
        required: true,
        description: '64-character lowercase hexadecimal SHA-256 digest of the sealed PDF.',
        schema: {
          type: 'string' as const,
          pattern: '^[a-f0-9]{64}$',
        },
      },
    ],
    responses: {
      '200': {
        description: 'Verification lookup result',
        content: {
          'application/json': {
            schema: {
              type: 'object' as const,
              required: [
                'verified',
                'sha256',
                'envelopeUuid',
                'completedAt',
                'aatlCertThumbprint',
                'tsaSerial',
                'tsaUrl',
                'signerCount',
                'status',
              ],
              properties: {
                verified: { type: 'boolean' as const },
                sha256: { type: 'string' as const },
                envelopeUuid: { type: 'string' as const, nullable: true },
                completedAt: { type: 'string' as const, nullable: true },
                aatlCertThumbprint: { type: 'string' as const, nullable: true },
                tsaSerial: { type: 'string' as const, nullable: true },
                tsaUrl: { type: 'string' as const, nullable: true },
                signerCount: { type: 'integer' as const },
                status: { type: 'string' as const, nullable: true },
              },
            },
          },
        },
      },
      '400': {
        description: 'Malformed SHA-256 digest parameter',
      },
      '429': {
        description: 'Rate limit exceeded',
      },
    },
  },
};

const adminAuditLogsExportPath = {
  get: {
    operationId: 'exportAdminAuditLogs',
    summary: 'Export redacted audit logs for SIEM ingestion (JSONL or CSV)',
    description:
      'Streams redacted audit log records in JSONL or CSV format. Requires an INSTANCE or ORGANISATION scoped API token, or an active instance admin session.',
    tags: ['SIEM'],
    parameters: [
      {
        name: 'format',
        in: 'query' as const,
        required: false,
        schema: {
          type: 'string' as const,
          enum: ['jsonl', 'csv'],
          default: 'jsonl',
        },
      },
      {
        name: 'from',
        in: 'query' as const,
        required: false,
        schema: {
          type: 'string' as const,
          format: 'date-time',
        },
      },
      {
        name: 'to',
        in: 'query' as const,
        required: false,
        schema: {
          type: 'string' as const,
          format: 'date-time',
        },
      },
      {
        name: 'organisationId',
        in: 'query' as const,
        required: false,
        schema: {
          type: 'string' as const,
        },
      },
      {
        name: 'cursor',
        in: 'query' as const,
        required: false,
        schema: {
          type: 'string' as const,
        },
      },
      {
        name: 'limit',
        in: 'query' as const,
        required: false,
        schema: {
          type: 'integer' as const,
          minimum: 1,
          maximum: 1000,
          default: 500,
        },
      },
    ],
    responses: {
      '200': {
        description: 'Streamed redacted audit log export',
        content: {
          'application/x-ndjson': {
            schema: {
              type: 'string' as const,
            },
          },
          'text/csv': {
            schema: {
              type: 'string' as const,
            },
          },
        },
      },
      '400': {
        description: 'Invalid query parameters or cursor',
      },
      '401': {
        description: 'Unauthorized',
      },
      '403': {
        description: 'Forbidden for token scope or tenant',
      },
    },
  },
};

const hoistConditionalRuleSchemas = <T extends Record<string, unknown>>(doc: T): T => {
  let sharedRuleSchema: Record<string, unknown> | null = null;

  const visit = (node: unknown): void => {
    if (!node || typeof node !== 'object') {
      return;
    }

    if (Array.isArray(node)) {
      for (const item of node) {
        visit(item);
      }
      return;
    }

    const record = node as Record<string, unknown>;

    if (record.properties && typeof record.properties === 'object' && !Array.isArray(record.properties)) {
      const props = record.properties as Record<string, unknown>;

      for (const ruleKey of ['visibilityRule', 'requiredRule']) {
        const propSchema = props[ruleKey];

        if (
          propSchema &&
          typeof propSchema === 'object' &&
          !Array.isArray(propSchema) &&
          !('$ref' in (propSchema as Record<string, unknown>))
        ) {
          if (!sharedRuleSchema) {
            sharedRuleSchema = propSchema as Record<string, unknown>;
          }

          props[ruleKey] = {
            $ref: '#/components/schemas/FieldConditionRule',
          };
        }
      }
    }

    for (const value of Object.values(record)) {
      visit(value);
    }
  };

  visit(doc.paths);

  if (!sharedRuleSchema) {
    return doc;
  }

  const existingComponents = (doc.components as Record<string, unknown> | undefined) ?? {};
  const existingSchemas = (existingComponents.schemas as Record<string, unknown> | undefined) ?? {};

  return {
    ...doc,
    components: {
      ...existingComponents,
      schemas: {
        ...existingSchemas,
        FieldConditionRule: sharedRuleSchema,
      },
    },
  };
};

export const openApiDocument = hoistConditionalRuleSchemas({
  ...generatedDocument,
  paths: {
    ...generatedDocument.paths,
    '/verify/{sha256}': publicVerifyPath,
    '/admin/audit-logs/export': adminAuditLogsExportPath,
  },

  /**
   * Dirty way to pass through the security field.
   */
  security: [
    {
      apiKey: [],
    },
  ],
});
