-- CreateEnum
CREATE TYPE "IdvVerificationStatus" AS ENUM ('NOT_REQUIRED', 'PENDING', 'VERIFIED', 'FAILED');

-- AlterTable
ALTER TABLE "Envelope"
  ADD COLUMN IF NOT EXISTS "accessPinHash" TEXT,
  ADD COLUMN IF NOT EXISTS "requireIdv" BOOLEAN NOT NULL DEFAULT false;

-- AlterTable
ALTER TABLE "Recipient"
  ADD COLUMN IF NOT EXISTS "accessPinHash" TEXT,
  ADD COLUMN IF NOT EXISTS "requireIdv" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS "idvProvider" TEXT,
  ADD COLUMN IF NOT EXISTS "idvSessionId" TEXT,
  ADD COLUMN IF NOT EXISTS "idvStatus" "IdvVerificationStatus" NOT NULL DEFAULT 'NOT_REQUIRED',
  ADD COLUMN IF NOT EXISTS "idvVerifiedAt" TIMESTAMP(3);

-- CreateIndex
CREATE UNIQUE INDEX IF NOT EXISTS "Recipient_idvSessionId_key" ON "Recipient"("idvSessionId");
