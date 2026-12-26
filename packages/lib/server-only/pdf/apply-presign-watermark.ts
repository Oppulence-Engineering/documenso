import crypto from 'node:crypto';

import { PDF, rgb } from '@libpdf/core';
import { DocumentStatus } from '@prisma/client';
import { z } from 'zod';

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
const sanitizeWatermarkAscii = (text: string): string => {
  let out = '';

  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 32 && code <= 126) {
      out += text[i];
    } else if (code === 9 || code === 10 || code === 13) {
      out += ' ';
    }
  }

  return out.trim().slice(0, 180);
};

export const buildWatermarkText = ({
  config,
  recipientEmail,
  viewerIp,
  now = new Date(),
}: {
  config: WatermarkConfig;
  recipientEmail?: string | null;
  viewerIp?: string | null;
  now?: Date;
}): string => {
  const parts: string[] = [];

  parts.push(config.textTemplate ?? 'CONFIDENTIAL');

  if (config.includeEmail && recipientEmail) {
    parts.push(recipientEmail.trim().toLowerCase());
  }

  if (config.includeDate) {
    parts.push(now.toISOString().slice(0, 10));
  }

  if (config.includeIpHash && viewerIp) {
    const ipHash = crypto.createHash('sha256').update(viewerIp.trim()).digest('hex').slice(0, 10);
    parts.push(`IP:${ipHash}`);
  }

  return sanitizeWatermarkAscii(parts.join(' | ')) || 'CONFIDENTIAL';
};

export const applyPresignWatermarkToPdf = async ({
  pdfBytes,
  config,
  envelopeStatus,
  recipientEmail,
  viewerIp,
  now = new Date(),
}: {
  pdfBytes: Uint8Array;
  config: WatermarkConfig | null | undefined;
  envelopeStatus: DocumentStatus;
  recipientEmail?: string | null;
  viewerIp?: string | null;
  now?: Date;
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
  });

  const pdf = await PDF.load(pdfBytes);
  const pages = pdf.getPages();

  for (const page of pages) {
    const { width, height } = page;
    const estimatedTextWidth = watermarkText.length * config.fontSize * 0.52;
    const x = Math.max(24, (width - estimatedTextWidth) / 2);
    const y = height / 2;

    page.drawText(watermarkText, {
      x,
      y,
      size: config.fontSize,
      color: rgb(0.45, 0.45, 0.45),
      opacity: config.opacity,
      rotate: {
        angle: 35,
        origin: 'center',
      },
    });
  }

  return await pdf.save();
};
