-- Bulk envelope creation & template-use batch tables over BullMQ (F104b / #40)
DO $$ BEGIN
  CREATE TYPE "EnvelopeBatchStatus" AS ENUM ('QUEUED', 'PROCESSING', 'COMPLETED', 'PARTIAL_FAILED', 'FAILED');
EXCEPTION
  WHEN duplicate_object THEN null;
END $$;

DO $$ BEGIN
  CREATE TYPE "EnvelopeBatchItemStatus" AS ENUM ('PENDING', 'PROCESSING', 'SUCCEEDED', 'FAILED');
EXCEPTION
  WHEN duplicate_object THEN null;
END $$;

CREATE TABLE IF NOT EXISTS "EnvelopeBatchJob" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "teamId" INTEGER NOT NULL,
  "userId" INTEGER NOT NULL,
  "templateEnvelopeId" TEXT NOT NULL,
  "idempotencyKey" TEXT,
  "status" "EnvelopeBatchStatus" NOT NULL DEFAULT 'QUEUED',
  "distributeDocument" BOOLEAN NOT NULL DEFAULT false,
  "totalItems" INTEGER NOT NULL,
  "succeededItems" INTEGER NOT NULL DEFAULT 0,
  "failedItems" INTEGER NOT NULL DEFAULT 0,
  "completedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "EnvelopeBatchJob_pkey" PRIMARY KEY ("id")
);

CREATE TABLE IF NOT EXISTS "EnvelopeBatchItem" (
  "id" TEXT NOT NULL,
  "batchId" TEXT NOT NULL,
  "teamId" INTEGER NOT NULL,
  "itemIndex" INTEGER NOT NULL,
  "externalId" TEXT,
  "itemIdempotencyKey" TEXT,
  "payloadJson" JSONB NOT NULL,
  "status" "EnvelopeBatchItemStatus" NOT NULL DEFAULT 'PENDING',
  "envelopeId" TEXT,
  "errorMessage" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "EnvelopeBatchItem_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "EnvelopeBatchJob_teamId_idempotencyKey_key"
  ON "EnvelopeBatchJob"("teamId", "idempotencyKey");

CREATE INDEX IF NOT EXISTS "EnvelopeBatchJob_organisationId_status_idx"
  ON "EnvelopeBatchJob"("organisationId", "status");

CREATE INDEX IF NOT EXISTS "EnvelopeBatchJob_teamId_createdAt_idx"
  ON "EnvelopeBatchJob"("teamId", "createdAt");

CREATE UNIQUE INDEX IF NOT EXISTS "EnvelopeBatchItem_teamId_itemIdempotencyKey_key"
  ON "EnvelopeBatchItem"("teamId", "itemIdempotencyKey");

CREATE INDEX IF NOT EXISTS "EnvelopeBatchItem_batchId_itemIndex_idx"
  ON "EnvelopeBatchItem"("batchId", "itemIndex");

ALTER TABLE "EnvelopeBatchItem"
  ADD CONSTRAINT "EnvelopeBatchItem_batchId_fkey"
  FOREIGN KEY ("batchId") REFERENCES "EnvelopeBatchJob"("id") ON DELETE CASCADE ON UPDATE CASCADE;
