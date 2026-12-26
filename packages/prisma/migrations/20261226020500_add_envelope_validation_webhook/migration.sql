-- Per-envelope/template synchronous pre-seal field.validate webhook hook (F092/F093 / #19)
DO $$ BEGIN
  CREATE TYPE "ValidationFailMode" AS ENUM ('FAIL_CLOSED', 'FAIL_OPEN');
EXCEPTION
  WHEN duplicate_object THEN null;
END $$;

ALTER TABLE "Envelope"
  ADD COLUMN IF NOT EXISTS "validationWebhookId" TEXT,
  ADD COLUMN IF NOT EXISTS "validationFailMode" "ValidationFailMode" NOT NULL DEFAULT 'FAIL_CLOSED';

CREATE INDEX IF NOT EXISTS "Envelope_validationWebhookId_idx"
  ON "Envelope"("validationWebhookId");
