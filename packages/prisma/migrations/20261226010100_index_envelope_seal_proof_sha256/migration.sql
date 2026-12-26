-- AlterTable
ALTER TABLE "EnvelopeSealProof" ADD COLUMN "postSealSha256" TEXT;
ALTER TABLE "EnvelopeSealProof" ADD COLUMN "itemHashes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

-- Backfill indexed hash columns from existing JSON proofs
UPDATE "EnvelopeSealProof"
SET
  "postSealSha256" = COALESCE("proof"->>'postSealSha256', NULL),
  "itemHashes" = COALESCE(
    ARRAY(
      SELECT item->>'postSealSha256'
      FROM jsonb_array_elements(COALESCE("proof"->'items', '[]'::jsonb)) AS item
      WHERE item->>'postSealSha256' IS NOT NULL
    ),
    ARRAY[]::TEXT[]
  )
WHERE "postSealSha256" IS NULL;

-- CreateIndex
CREATE INDEX "EnvelopeSealProof_postSealSha256_idx" ON "EnvelopeSealProof"("postSealSha256");
CREATE INDEX "EnvelopeSealProof_itemHashes_idx" ON "EnvelopeSealProof" USING GIN ("itemHashes");
