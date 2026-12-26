-- CreateEnum
CREATE TYPE "EncryptionKeyStatus" AS ENUM ('ACTIVE', 'REVOKED');

-- AlterTable
ALTER TABLE "Envelope"
  ADD COLUMN IF NOT EXISTS "accessPolicyJson" JSONB;

-- AlterTable
ALTER TABLE "OrganisationGlobalSettings"
  ADD COLUMN IF NOT EXISTS "accessPolicyJson" JSONB;

-- CreateTable
CREATE TABLE IF NOT EXISTS "OrganisationEncryptionKey" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "kmsKeyArn" TEXT NOT NULL,
  "kmsRegion" TEXT NOT NULL,
  "status" "EncryptionKeyStatus" NOT NULL DEFAULT 'ACTIVE',
  "revokedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "OrganisationEncryptionKey_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "EnvelopeDek" (
  "id" TEXT NOT NULL,
  "envelopeId" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "kmsKeyArn" TEXT NOT NULL,
  "kmsRegion" TEXT NOT NULL DEFAULT 'us-east-1',
  "wrappedDekBase64" TEXT NOT NULL,
  "algorithm" TEXT NOT NULL DEFAULT 'AES-256-GCM',
  "keyVersion" INTEGER NOT NULL DEFAULT 1,
  "destroyedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "EnvelopeDek_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX IF NOT EXISTS "OrganisationEncryptionKey_organisationId_key"
  ON "OrganisationEncryptionKey"("organisationId");

-- CreateIndex
CREATE UNIQUE INDEX IF NOT EXISTS "EnvelopeDek_envelopeId_key"
  ON "EnvelopeDek"("envelopeId");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "EnvelopeDek_organisationId_idx"
  ON "EnvelopeDek"("organisationId");

-- AddForeignKey
ALTER TABLE "OrganisationEncryptionKey"
  ADD CONSTRAINT "OrganisationEncryptionKey_organisationId_fkey"
  FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EnvelopeDek"
  ADD CONSTRAINT "EnvelopeDek_envelopeId_fkey"
  FOREIGN KEY ("envelopeId") REFERENCES "Envelope"("id") ON DELETE CASCADE ON UPDATE CASCADE;
