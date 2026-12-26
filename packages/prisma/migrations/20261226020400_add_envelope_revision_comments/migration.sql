-- Inline page-region negotiation comments and revision supersession link (F020 / #18)
ALTER TABLE "Envelope"
  ADD COLUMN IF NOT EXISTS "allowNegotiation" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS "supersededByEnvelopeId" TEXT;

CREATE INDEX IF NOT EXISTS "Envelope_supersededByEnvelopeId_idx"
  ON "Envelope"("supersededByEnvelopeId");

CREATE TABLE IF NOT EXISTS "EnvelopeRevisionComment" (
  "id" TEXT NOT NULL,
  "envelopeId" TEXT NOT NULL,
  "recipientId" INTEGER NOT NULL,
  "envelopeItemId" TEXT,
  "page" INTEGER NOT NULL,
  "x" DOUBLE PRECISION NOT NULL,
  "y" DOUBLE PRECISION NOT NULL,
  "w" DOUBLE PRECISION NOT NULL,
  "h" DOUBLE PRECISION NOT NULL,
  "text" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "EnvelopeRevisionComment_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "EnvelopeRevisionComment_page_chk" CHECK ("page" >= 1),
  CONSTRAINT "EnvelopeRevisionComment_bbox_chk" CHECK (
    "x" >= 0 AND "x" <= 1 AND
    "y" >= 0 AND "y" <= 1 AND
    "w" > 0 AND "w" <= 1 AND
    "h" > 0 AND "h" <= 1
  )
);

CREATE INDEX IF NOT EXISTS "EnvelopeRevisionComment_envelopeId_createdAt_idx"
  ON "EnvelopeRevisionComment"("envelopeId", "createdAt");

CREATE INDEX IF NOT EXISTS "EnvelopeRevisionComment_envelopeId_recipientId_idx"
  ON "EnvelopeRevisionComment"("envelopeId", "recipientId");

ALTER TABLE "EnvelopeRevisionComment"
  ADD CONSTRAINT "EnvelopeRevisionComment_envelopeId_fkey"
  FOREIGN KEY ("envelopeId") REFERENCES "Envelope"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "EnvelopeRevisionComment"
  ADD CONSTRAINT "EnvelopeRevisionComment_recipientId_fkey"
  FOREIGN KEY ("recipientId") REFERENCES "Recipient"("id") ON DELETE CASCADE ON UPDATE CASCADE;
