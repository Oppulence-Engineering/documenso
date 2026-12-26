-- AlterTable
ALTER TABLE "Envelope"
  ADD COLUMN IF NOT EXISTS "requireFreshStepUp" BOOLEAN NOT NULL DEFAULT false;
