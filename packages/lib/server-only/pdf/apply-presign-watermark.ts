import crypto from 'node:crypto';

import { PDF, rgb } from '@libpdf/core';
import { DocumentStatus } from '@prisma/client';
import { z } from 'zod';

import { AppError } from '../../errors/app-error';
import { env } from '../../utils/env';

const WATERMARK_IP_HKDF_SALT = 'documenso-watermark-ip-salt-v1';
const WATERMARK_IP_HKDF_INFO = 'documenso:watermark-ip:v1';

export const ZWatermarkConfigSchema = z.object({
  enabled: z.boolean(),
  textTemplate: z.string().trim().min(1).max(120).optional(),
  opacity: z.number().min(0.05).max(0.6).default(0.18),
  fontSize: z.number().int().min(10).max(72).default(24),
  includeEmail: z.boolean().default(true),
  includeDate: z.boolean().default(true),
  includeIpHash: z.boolean().default(false),
});

export type WatermarkConfig = z.infer<typeof ZWatermarkConfigSchema>;

export const parseWatermarkConfig = (raw: unknown): WatermarkConfig | null => {
  if (!raw || typeof raw !== 'object') {
    return null;
  }

  const parsed = ZWatermarkConfigSchema.safeParse(raw);

  if (!parsed.success) {
    return null;
  }

  return parsed.data;
};

/**
 * Normalizes watermark text to printable ASCII so standard PDF Helvetica rendering
 * never throws on unsupported glyphs or control characters.
 */
const sanitizeWatermarkAscii = (text: string, maxLength: number): string => {
  let out = '';

  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 32 && code <= 126) {
      out += text[i];
    } else if (code === 9 || code === 10 || code === 13) {
      out += ' ';
    }
  }

  return out.trim().slice(0, maxLength);
};

const computeViewerIpTag = (viewerIp: string, secretOverride?: string): string => {
  const secret =
    secretOverride?.trim() ||
    env('NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY')?.trim() ||
    env('NEXT_PRIVATE_ENCRYPTION_KEY')?.trim() ||
    (process.env.NODE_ENV === 'test' ? 'test-watermark-ip-hmac-key-only' : '');

  if (!secret) {
    throw new AppError('WATERMARK_FAILED', {
      message: 'Server encryption secret is not configured for viewer IP watermarking',
      statusCode: 500,
    });
  }

  const key = Buffer.from(
    crypto.hkdfSync('sha256', Buffer.from(secret, 'utf8'), WATERMARK_IP_HKDF_SALT, WATERMARK_IP_HKDF_INFO, 32),
  );

  return crypto.createHmac('sha256', key).update(viewerIp.trim(), 'utf8').digest('hex').slice(0, 10);
};

export const buildWatermarkText = ({
  config,
  recipientEmail,
  viewerIp,
  now = new Date(),
  secretOverride,
}: {
  config: WatermarkConfig;
  recipientEmail?: string | null;
  viewerIp?: string | null;
  now?: Date;
  secretOverride?: string;
}): string => {
  const parts: string[] = [];

  // Bound template and email individually so date and viewer IP attribution are never truncated.
  const templatePart = sanitizeWatermarkAscii(config.textTemplate ?? 'CONFIDENTIAL', 80) || 'CONFIDENTIAL';
  parts.push(templatePart);

  if (config.includeEmail && recipientEmail) {
    const emailPart = sanitizeWatermarkAscii(recipientEmail.trim().toLowerCase(), 64);
    if (emailPart) {
      parts.push(emailPart);
    }
  }

  if (config.includeDate) {
    parts.push(now.toISOString().slice(0, 10));
  }

  if (config.includeIpHash && viewerIp) {
    parts.push(`IP:${computeViewerIpTag(viewerIp, secretOverride)}`);
  }

  return parts.join(' | ');
};

export const applyPresignWatermarkToPdf = async ({
  pdfBytes,
  config,
  envelopeStatus,
  recipientEmail,
  viewerIp,
  now = new Date(),
  secretOverride,
}: {
  pdfBytes: Uint8Array;
  config: WatermarkConfig | null | undefined;
  envelopeStatus: DocumentStatus;
  recipientEmail?: string | null;
  viewerIp?: string | null;
  now?: Date;
  secretOverride?: string;
}): Promise<Uint8Array> => {
  // Never mutate sealed/completed PDF bytes so PAdES-LTV signatures remain cryptographically intact.
  if (envelopeStatus === DocumentStatus.COMPLETED || !config || !config.enabled) {
    return pdfBytes;
  }

  const watermarkText = buildWatermarkText({
    config,
    recipientEmail,
    viewerIp,
    now,
    secretOverride,
  });

  try {
    const pdf = await PDF.load(pdfBytes);

    if (pdf.isEncrypted && !pdf.isAuthenticated) {
      throw new AppError('WATERMARK_FAILED', {
        message: 'Encrypted PDF cannot be watermarked prior to signing',
        statusCode: 422,
      });
    }

    const pages = pdf.getPages();
    const diagRad = (35 * Math.PI) / 180;
    const cosDiag = Math.cos(diagRad);
    const sinDiag = Math.sin(diagRad);

    for (const page of pages) {
      const cropBox = page.getCropBox();
      const rotation = ((page.rotation % 360) + 360) % 360;
      const cx = cropBox.x + cropBox.width / 2;
      const cy = cropBox.y + cropBox.height / 2;

      const visWidth = rotation === 90 || rotation === 270 ? cropBox.height : cropBox.width;
      const visHeight = rotation === 90 || rotation === 270 ? cropBox.width : cropBox.height;

      // Exact maximum centered 35-degree chord fitting inside the visible CropBox on portrait, narrow, or wide pages.
      const maxSpan = Math.min(visWidth / cosDiag, visHeight / sinDiag) * 0.84;

      // Conservative Helvetica glyph-width factor (0.68 em) prevents uppercase/wide strings from clipping margins.
      const rawTextWidthAtUnitSize = Math.max(1, watermarkText.length * 0.68);
      const effectiveFontSize = Math.max(4, Math.min(config.fontSize, Math.floor(maxSpan / rawTextWidthAtUnitSize)));
      const estimatedTextWidth = rawTextWidthAtUnitSize * effectiveFontSize;

      page.drawText(watermarkText, {
        x: cx - estimatedTextWidth / 2,
        y: cy - effectiveFontSize * 0.35,
        size: effectiveFontSize,
        color: rgb(0.45, 0.45, 0.45),
        opacity: config.opacity,
        rotate: {
          angle: (35 + rotation) % 360,
          origin: {
            x: cx,
            y: cy,
          },
        },
      });
    }

    return await pdf.save();
  } catch (err) {
    if (err instanceof AppError) {
      throw err;
    }

    throw new AppError('WATERMARK_FAILED', {
      message: `Failed to apply pre-sign watermark: ${err instanceof Error ? err.message : String(err)}`,
      statusCode: 422,
    });
  }
};
