-- CreateTable
CREATE TABLE IF NOT EXISTS "RetentionPolicy" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "retentionDays" INTEGER NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "RetentionPolicy_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE IF NOT EXISTS "ShredCertificate" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "teamId" INTEGER NOT NULL,
  "envelopeId" TEXT NOT NULL,
  "envelopeSecondaryId" TEXT NOT NULL,
  "shreddedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "deletedObjectKeysCount" INTEGER NOT NULL DEFAULT 0,
  "dekDestroyed" BOOLEAN NOT NULL DEFAULT false,
  "recipientCount" INTEGER NOT NULL DEFAULT 0,
  "certificateSha256" TEXT NOT NULL,
  "executedBy" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "ShredCertificate_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX IF NOT EXISTS "RetentionPolicy_organisationId_key"
  ON "RetentionPolicy"("organisationId");

-- CreateIndex
CREATE UNIQUE INDEX IF NOT EXISTS "ShredCertificate_envelopeId_key"
  ON "ShredCertificate"("envelopeId");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "ShredCertificate_organisationId_shreddedAt_idx"
  ON "ShredCertificate"("organisationId", "shreddedAt");

-- AddForeignKey
ALTER TABLE "RetentionPolicy"
  ADD CONSTRAINT "RetentionPolicy_organisationId_fkey"
  FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ShredCertificate"
  ADD CONSTRAINT "ShredCertificate_envelopeId_fkey"
  FOREIGN KEY ("envelopeId") REFERENCES "Envelope"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Harden the DocumentAuditLog immutability trigger so even when documenso.allow_gdpr_audit_shred = 'on',
-- audit rows belonging to a legalHold = true envelope remain strictly untouchable.
CREATE OR REPLACE FUNCTION documenso_guard_audit_log_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF current_setting('documenso.allow_gdpr_audit_shred', true) = 'on' THEN
    IF OLD."envelopeId" IS NOT NULL
       AND EXISTS (
         SELECT 1
         FROM "Envelope"
         WHERE "id" = OLD."envelopeId"
           AND "legalHold" = true
       ) THEN
      RAISE EXCEPTION 'Cannot GDPR-shred audit logs for envelope % while legalHold is active', OLD."envelopeId"
        USING ERRCODE = 'check_violation';
    END IF;

    IF TG_OP = 'DELETE' THEN
      RETURN OLD;
    END IF;

    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE'
     AND OLD."envelopeId" IS NOT NULL
     AND NEW."envelopeId" IS NULL
     AND NOT EXISTS (SELECT 1 FROM "Envelope" WHERE "id" = OLD."envelopeId")
     AND NEW."id" IS NOT DISTINCT FROM OLD."id"
     AND NEW."createdAt" IS NOT DISTINCT FROM OLD."createdAt"
     AND NEW."type" IS NOT DISTINCT FROM OLD."type"
     AND NEW."data" IS NOT DISTINCT FROM OLD."data"
     AND NEW."sequenceNumber" IS NOT DISTINCT FROM OLD."sequenceNumber"
     AND NEW."prevEventSha256" IS NOT DISTINCT FROM OLD."prevEventSha256"
     AND NEW."eventSha256" IS NOT DISTINCT FROM OLD."eventSha256"
     AND NEW."name" IS NOT DISTINCT FROM OLD."name"
     AND NEW."email" IS NOT DISTINCT FROM OLD."email"
     AND NEW."userId" IS NOT DISTINCT FROM OLD."userId"
     AND NEW."userAgent" IS NOT DISTINCT FROM OLD."userAgent"
     AND NEW."ipAddress" IS NOT DISTINCT FROM OLD."ipAddress"
  THEN
    RETURN NEW;
  END IF;

  RAISE EXCEPTION 'DocumentAuditLog rows are append-only and immutable';
END;
$$;
