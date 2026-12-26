-- AlterTable
ALTER TABLE "Envelope"
  ADD COLUMN IF NOT EXISTS "legalHold" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS "legalHoldReason" TEXT,
  ADD COLUMN IF NOT EXISTS "legalHoldSetByUserId" INTEGER,
  ADD COLUMN IF NOT EXISTS "legalHoldSetAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "retentionExpiresAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "shreddedAt" TIMESTAMP(3);

-- CreateIndex
CREATE INDEX IF NOT EXISTS "Envelope_legalHold_retentionExpiresAt_shreddedAt_idx"
  ON "Envelope"("legalHold", "retentionExpiresAt", "shreddedAt");

-- Database-level fail-closed guard ensuring envelopes under legal hold can never be
-- deleted, soft-deleted, cancelled, or crypto-shredded (even in a single UPDATE that
-- attempts to drop legalHold atomically alongside a destructive column change).
CREATE OR REPLACE FUNCTION documenso_guard_legal_hold_envelope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD."legalHold" = true THEN
      RAISE EXCEPTION 'Envelope % is under legal hold and cannot be deleted', OLD."id"
        USING ERRCODE = 'check_violation';
    END IF;
    RETURN OLD;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF NEW."legalHold" = true AND NEW."shreddedAt" IS NOT NULL THEN
      RAISE EXCEPTION 'Envelope % cannot be both under legal hold and shredded', NEW."id"
        USING ERRCODE = 'check_violation';
    END IF;

    IF OLD."legalHold" = true THEN
      IF NEW."deletedAt" IS DISTINCT FROM OLD."deletedAt"
         OR NEW."shreddedAt" IS DISTINCT FROM OLD."shreddedAt"
         OR (NEW."status" = 'CANCELLED' AND OLD."status" IS DISTINCT FROM 'CANCELLED') THEN
        RAISE EXCEPTION 'Envelope % is under legal hold and cannot be deleted, cancelled, or shredded', OLD."id"
          USING ERRCODE = 'check_violation';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_envelope_legal_hold_guard ON "Envelope";

CREATE TRIGGER trg_envelope_legal_hold_guard
BEFORE UPDATE OR DELETE ON "Envelope"
FOR EACH ROW
EXECUTE FUNCTION documenso_guard_legal_hold_envelope();
