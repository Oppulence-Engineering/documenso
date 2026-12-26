-- Add per-envelope SHA-256 hash chain columns and append-only immutability trigger on DocumentAuditLog (F105 / #38)
ALTER TABLE "DocumentAuditLog"
  ADD COLUMN IF NOT EXISTS "sequenceNumber" INTEGER,
  ADD COLUMN IF NOT EXISTS "prevEventSha256" TEXT,
  ADD COLUMN IF NOT EXISTS "eventSha256" TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS "DocumentAuditLog_envelopeId_sequenceNumber_key"
  ON "DocumentAuditLog"("envelopeId", "sequenceNumber");

-- Deterministic canonical JSON serializer matching JavaScript lexicographical key ordering.
CREATE OR REPLACE FUNCTION documenso_canonical_json(val jsonb)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
  v_type text := jsonb_typeof(val);
  v_result text;
BEGIN
  IF v_type = 'object' THEN
    SELECT '{' || COALESCE(
      string_agg(to_json(k)::text || ':' || documenso_canonical_json(v), ',' ORDER BY k COLLATE "C"),
      ''
    ) || '}'
    INTO v_result
    FROM jsonb_each(val) AS t(k, v);
    RETURN v_result;
  ELSIF v_type = 'array' THEN
    SELECT '[' || COALESCE(
      string_agg(documenso_canonical_json(elem), ',' ORDER BY ord),
      ''
    ) || ']'
    INTO v_result
    FROM jsonb_array_elements(val) WITH ORDINALITY AS t(elem, ord);
    RETURN v_result;
  ELSIF v_type = 'string' THEN
    RETURN to_json(val #>> '{}')::text;
  ELSE
    RETURN val::text;
  END IF;
END;
$$;

-- Serialize per-envelope audit log writes via transaction-scoped advisory lock and
-- compute contiguous monotonic sequenceNumber, prevEventSha256, and eventSha256.
CREATE OR REPLACE FUNCTION documenso_chain_document_audit_log()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
  v_prev_seq integer;
  v_prev_hash text;
  v_created_iso text;
  v_canonical_data text;
  v_payload text;
BEGIN
  IF NEW."envelopeId" IS NULL THEN
    RETURN NEW;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(NEW."envelopeId", 0));

  SELECT "sequenceNumber", "eventSha256"
  INTO v_prev_seq, v_prev_hash
  FROM "DocumentAuditLog"
  WHERE "envelopeId" = NEW."envelopeId"
    AND "sequenceNumber" IS NOT NULL
  ORDER BY "sequenceNumber" DESC
  LIMIT 1;

  NEW."sequenceNumber" := COALESCE(v_prev_seq, 0) + 1;
  NEW."prevEventSha256" := COALESCE(v_prev_hash, repeat('0', 64));
  NEW."createdAt" := date_trunc('milliseconds', COALESCE(NEW."createdAt", CURRENT_TIMESTAMP));

  v_created_iso := to_char(NEW."createdAt", 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"');
  v_canonical_data := documenso_canonical_json(COALESCE(NEW."data", '{}'::jsonb));
  v_payload := NEW."envelopeId"
    || '|' || NEW."sequenceNumber"::text
    || '|' || NEW."type"
    || '|' || v_created_iso
    || '|' || v_canonical_data
    || '|' || NEW."prevEventSha256";

  NEW."eventSha256" := encode(sha256(convert_to(v_payload, 'UTF8')), 'hex');

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_document_audit_log_hash_chain ON "DocumentAuditLog";
CREATE TRIGGER trg_document_audit_log_hash_chain
BEFORE INSERT ON "DocumentAuditLog"
FOR EACH ROW
EXECUTE FUNCTION documenso_chain_document_audit_log();

-- Enforce append-only immutability on DocumentAuditLog unless the authorized GDPR
-- retention shredder explicitly activates the transaction-local session guard.
CREATE OR REPLACE FUNCTION documenso_guard_audit_log_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF current_setting('documenso.allow_gdpr_audit_shred', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'DocumentAuditLog rows are append-only and immutable';
  END IF;

  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_document_audit_log_immutable ON "DocumentAuditLog";
CREATE TRIGGER trg_document_audit_log_immutable
BEFORE UPDATE OR DELETE ON "DocumentAuditLog"
FOR EACH ROW
EXECUTE FUNCTION documenso_guard_audit_log_immutability();
