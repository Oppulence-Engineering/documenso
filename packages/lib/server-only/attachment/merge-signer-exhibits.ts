import { PDFDocument } from '@cantoo/pdf-lib';
import { PDF } from '@libpdf/core';

import type { SignerAttachmentMimeType } from './validate-signer-attachment';

export type SignerExhibitInput = {
  mimeType: SignerAttachmentMimeType;
  bytes: Buffer;
  label?: string;
};

const LETTER_WIDTH = 612;
const LETTER_HEIGHT = 792;
const EXHIBIT_MARGIN = 36;

const convertImageExhibitToPdfBytes = async (
  mimeType: 'image/png' | 'image/jpeg',
  bytes: Buffer,
): Promise<Uint8Array> => {
  const imageDoc = await PDFDocument.create();
  const embedded = mimeType === 'image/png' ? await imageDoc.embedPng(bytes) : await imageDoc.embedJpg(bytes);

  const page = imageDoc.addPage([LETTER_WIDTH, LETTER_HEIGHT]);
  const maxWidth = LETTER_WIDTH - EXHIBIT_MARGIN * 2;
  const maxHeight = LETTER_HEIGHT - EXHIBIT_MARGIN * 2;
  const scale = Math.min(maxWidth / embedded.width, maxHeight / embedded.height, 1);

  const drawWidth = embedded.width * scale;
  const drawHeight = embedded.height * scale;

  page.drawImage(embedded, {
    x: (LETTER_WIDTH - drawWidth) / 2,
    y: (LETTER_HEIGHT - drawHeight) / 2,
    width: drawWidth,
    height: drawHeight,
  });

  return await imageDoc.save();
};

/**
 * Appends validated PDF/PNG/JPEG signer exhibits onto the target PDF prior to `signPdf()`,
 * returning the number of exhibit pages appended.
 */
export const appendSignerExhibitsToPdf = async (
  pdfDoc: PDF,
  exhibits: readonly SignerExhibitInput[],
): Promise<number> => {
  let appendedPages = 0;

  for (const exhibit of exhibits) {
    const exhibitPdfBytes =
      exhibit.mimeType === 'application/pdf'
        ? exhibit.bytes
        : await convertImageExhibitToPdfBytes(exhibit.mimeType, exhibit.bytes);

    const exhibitDoc = await PDF.load(exhibitPdfBytes);
    const pageCount = exhibitDoc.getPageCount();

    if (pageCount > 0) {
      await pdfDoc.copyPagesFrom(
        exhibitDoc,
        Array.from({ length: pageCount }, (_, index) => index),
      );
      appendedPages += pageCount;
    }
  }

  return appendedPages;
};
