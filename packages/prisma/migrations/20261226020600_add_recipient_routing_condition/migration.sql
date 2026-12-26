-- Conditional sequential recipient gating (F103 / #37)
ALTER TYPE "SigningStatus" ADD VALUE IF NOT EXISTS 'SKIPPED_BY_CONDITION';

ALTER TABLE "Recipient"
  ADD COLUMN IF NOT EXISTS "routingConditionJson" JSONB;
