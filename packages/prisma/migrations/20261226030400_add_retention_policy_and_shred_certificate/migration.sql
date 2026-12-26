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
  "envelopeId" TEXT,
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

-- CreateIndex
CREATE INDEX IF NOT EXISTS "DocumentAuditLog_createdAt_id_idx"
  ON "DocumentAuditLog"("createdAt", "id");

-- CreateIndex
CREATE INDEX IF NOT EXISTS "UserSecurityAuditLog_createdAt_id_idx"
  ON "UserSecurityAuditLog"("createdAt", "id");

-- AddForeignKey
ALTER TABLE "RetentionPolicy"
  ADD CONSTRAINT "RetentionPolicy_organisationId_fkey"
  FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Keep GDPR erasure proof rows intact even if the parent envelope is later hard-deleted.
ALTER TABLE "ShredCertificate"
  ADD CONSTRAINT "ShredCertificate_envelopeId_fkey"
  FOREIGN KEY ("envelopeId") REFERENCES "Envelope"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Harden the DocumentAuditLog immutability trigger so even when documenso.allow_gdpr_audit_shred = 'on':
-- 1. DELETE is strictly forbidden,
-- 2. Rows belonging to a legalHold = true envelope are untouchable,
-- 3. Only PII columns (email, name, ipAddress, userAgent) may be nulled while all hash-chained
--    and structural columns remain bit-for-bit identical.
CREATE OR REPLACE FUNCTION documenso_guard_audit_log_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF current_setting('documenso.allow_gdpr_audit_shred', true) = 'on' THEN
    IF TG_OP = 'DELETE' THEN
      RAISE EXCEPTION 'DocumentAuditLog rows cannot be deleted even during GDPR shredding';
    END IF;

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

    IF NEW."id" IS NOT DISTINCT FROM OLD."id"
       AND NEW."envelopeId" IS NOT DISTINCT FROM OLD."envelopeId"
       AND NEW."createdAt" IS NOT DISTINCT FROM OLD."createdAt"
       AND NEW."type" IS NOT DISTINCT FROM OLD."type"
       AND NEW."data" IS NOT DISTINCT FROM OLD."data"
       AND NEW."sequenceNumber" IS NOT DISTINCT FROM OLD."sequenceNumber"
       AND NEW."prevEventSha256" IS NOT DISTINCT FROM OLD."prevEventSha256"
       AND NEW."eventSha256" IS NOT DISTINCT FROM OLD."eventSha256"
       AND NEW."userId" IS NOT DISTINCT FROM OLD."userId"
       AND (NEW."email" IS NULL OR NEW."email" IS NOT DISTINCT FROM OLD."email")
       AND (NEW."name" IS NULL OR NEW."name" IS NOT DISTINCT FROM OLD."name")
       AND (NEW."ipAddress" IS NULL OR NEW."ipAddress" IS NOT DISTINCT FROM OLD."ipAddress")
       AND (NEW."userAgent" IS NULL OR NEW."userAgent" IS NOT DISTINCT FROM OLD."userAgent")
    THEN
      RETURN NEW;
    END IF;

    RAISE EXCEPTION 'GDPR audit shredding may only null PII columns (email, name, ipAddress, userAgent)';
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
