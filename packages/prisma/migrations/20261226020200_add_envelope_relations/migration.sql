-- Generic parent/child, amendment, exhibit, and supersession relationship graph (F101b / #39)
DO $$ BEGIN
  CREATE TYPE "EnvelopeRelationType" AS ENUM ('AMENDS', 'SUPERSEDES', 'EXHIBIT_OF', 'PARENT_OF', 'RELATED');
EXCEPTION
  WHEN duplicate_object THEN null;
END $$;

CREATE TABLE IF NOT EXISTS "EnvelopeRelation" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "teamId" INTEGER NOT NULL,
  "sourceEnvelopeId" TEXT NOT NULL,
  "targetEnvelopeId" TEXT NOT NULL,
  "relationType" "EnvelopeRelationType" NOT NULL,
  "effectiveAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "EnvelopeRelation_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "EnvelopeRelation_no_self_loop_chk" CHECK ("sourceEnvelopeId" <> "targetEnvelopeId")
);

CREATE UNIQUE INDEX IF NOT EXISTS "EnvelopeRelation_sourceEnvelopeId_targetEnvelopeId_relationType_key"
  ON "EnvelopeRelation"("sourceEnvelopeId", "targetEnvelopeId", "relationType");

CREATE INDEX IF NOT EXISTS "EnvelopeRelation_sourceEnvelopeId_relationType_idx"
  ON "EnvelopeRelation"("sourceEnvelopeId", "relationType");

CREATE INDEX IF NOT EXISTS "EnvelopeRelation_targetEnvelopeId_relationType_idx"
  ON "EnvelopeRelation"("targetEnvelopeId", "relationType");

CREATE INDEX IF NOT EXISTS "EnvelopeRelation_organisationId_teamId_idx"
  ON "EnvelopeRelation"("organisationId", "teamId");

ALTER TABLE "EnvelopeRelation"
  ADD CONSTRAINT "EnvelopeRelation_sourceEnvelopeId_fkey"
  FOREIGN KEY ("sourceEnvelopeId") REFERENCES "Envelope"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "EnvelopeRelation"
  ADD CONSTRAINT "EnvelopeRelation_targetEnvelopeId_fkey"
  FOREIGN KEY ("targetEnvelopeId") REFERENCES "Envelope"("id") ON DELETE CASCADE ON UPDATE CASCADE;
