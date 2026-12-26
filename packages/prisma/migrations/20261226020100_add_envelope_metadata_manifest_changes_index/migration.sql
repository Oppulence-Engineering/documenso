-- Add opaque Envelope.metadata JSONB (<= 16 KB app-validated, GIN-indexed),
-- optional manifestSha256 binding, and (updatedAt, id) keyset pagination index (F101 / F102 / F106 / #20).
ALTER TABLE "Envelope"
  ADD COLUMN IF NOT EXISTS "metadata" JSONB,
  ADD COLUMN IF NOT EXISTS "manifestSha256" TEXT;

CREATE INDEX IF NOT EXISTS "Envelope_metadata_gin_idx"
  ON "Envelope" USING GIN ("metadata");

CREATE INDEX IF NOT EXISTS "Envelope_updatedAt_id_idx"
  ON "Envelope"("updatedAt", "id");
