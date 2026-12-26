-- Signer binary file-upload attachments with SHA-256 checksums and optional exhibit merge (F019 / #17)
CREATE TABLE IF NOT EXISTS "EnvelopeSignerAttachment" (
  "id" TEXT NOT NULL,
  "envelopeId" TEXT NOT NULL,
  "recipientId" INTEGER NOT NULL,
  "label" TEXT NOT NULL,
  "fileName" TEXT NOT NULL,
  "mimeType" TEXT NOT NULL,
  "byteLength" INTEGER NOT NULL,
  "sha256" TEXT NOT NULL,
  "storageType" "DocumentDataType" NOT NULL,
  "storageKey" TEXT NOT NULL,
  "mergeIntoSealedPdf" BOOLEAN NOT NULL DEFAULT false,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "EnvelopeSignerAttachment_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "EnvelopeSignerAttachment_envelopeId_recipientId_idx"
  ON "EnvelopeSignerAttachment"("envelopeId", "recipientId");

CREATE INDEX IF NOT EXISTS "EnvelopeSignerAttachment_envelopeId_createdAt_idx"
  ON "EnvelopeSignerAttachment"("envelopeId", "createdAt");

ALTER TABLE "EnvelopeSignerAttachment"
  ADD CONSTRAINT "EnvelopeSignerAttachment_envelopeId_fkey"
  FOREIGN KEY ("envelopeId") REFERENCES "Envelope"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "EnvelopeSignerAttachment"
  ADD CONSTRAINT "EnvelopeSignerAttachment_recipientId_fkey"
  FOREIGN KEY ("recipientId") REFERENCES "Recipient"("id") ON DELETE CASCADE ON UPDATE CASCADE;
