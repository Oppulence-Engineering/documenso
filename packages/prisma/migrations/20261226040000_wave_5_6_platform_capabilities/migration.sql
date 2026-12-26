-- Wave 5 & Wave 6 Platform Capabilities Migration

CREATE TYPE "ReassignmentPolicy" AS ENUM ('DISABLED', 'SAME_EMAIL_DOMAIN', 'ANY_EMAIL');
CREATE TYPE "RevisionCommentStatus" AS ENUM ('OPEN', 'RESOLVED', 'REJECTED');
CREATE TYPE "EnvelopeEngagementEventType" AS ENUM ('OPENED', 'PAGE_VIEWED', 'DOWNLOADED', 'PRINTED');
CREATE TYPE "RecipientAttestationType" AS ENUM ('BIOMETRIC_IDV', 'STEP_UP_AUTH', 'VERIFIED_EXHIBIT');

ALTER TABLE "Envelope"
  ADD COLUMN "reassignmentPolicy" "ReassignmentPolicy" NOT NULL DEFAULT 'DISABLED',
  ADD COLUMN "scheduledSendAt" TIMESTAMP(3),
  ADD COLUMN "expiresAt" TIMESTAMP(3),
  ADD COLUMN "expirationNotifiedAt" TIMESTAMP(3),
  ADD COLUMN "reminderScheduleJson" JSONB,
  ADD COLUMN "watermarkConfigJson" JSONB,
  ADD COLUMN "distributionChannels" TEXT[] NOT NULL DEFAULT ARRAY['email']::TEXT[];

CREATE INDEX "Envelope_status_scheduledSendAt_idx" ON "Envelope"("status", "scheduledSendAt");
CREATE INDEX "Envelope_status_expiresAt_idx" ON "Envelope"("status", "expiresAt");

ALTER TABLE "EnvelopeRevisionComment"
  ADD COLUMN "parentCommentId" TEXT,
  ADD COLUMN "status" "RevisionCommentStatus" NOT NULL DEFAULT 'OPEN',
  ADD COLUMN "resolvedInVersion" INTEGER,
  ADD COLUMN "resolvedByUserId" INTEGER,
  ADD COLUMN "resolvedAt" TIMESTAMP(3);

CREATE INDEX "EnvelopeRevisionComment_envelopeId_status_idx" ON "EnvelopeRevisionComment"("envelopeId", "status");

CREATE TABLE "EnvelopeEngagementEvent" (
  "id" TEXT NOT NULL,
  "envelopeId" TEXT NOT NULL,
  "recipientId" INTEGER,
  "eventType" "EnvelopeEngagementEventType" NOT NULL,
  "page" INTEGER,
  "dwellMs" INTEGER,
  "deviceCategory" TEXT,
  "sessionHash" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "EnvelopeEngagementEvent_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "EnvelopeEngagementEvent_envelopeId_createdAt_idx" ON "EnvelopeEngagementEvent"("envelopeId", "createdAt");
CREATE INDEX "EnvelopeEngagementEvent_envelopeId_recipientId_page_idx" ON "EnvelopeEngagementEvent"("envelopeId", "recipientId", "page");

ALTER TABLE "EnvelopeEngagementEvent"
  ADD CONSTRAINT "EnvelopeEngagementEvent_envelopeId_fkey"
  FOREIGN KEY ("envelopeId") REFERENCES "Envelope"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "EnvelopeItemVersion" (
  "id" TEXT NOT NULL,
  "envelopeId" TEXT NOT NULL,
  "envelopeItemId" TEXT NOT NULL,
  "versionNumber" INTEGER NOT NULL,
  "documentDataId" TEXT NOT NULL,
  "sha256" TEXT NOT NULL,
  "pageCount" INTEGER NOT NULL DEFAULT 1,
  "changeSummary" TEXT,
  "createdByUserId" INTEGER,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "EnvelopeItemVersion_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "EnvelopeItemVersion_envelopeItemId_versionNumber_key" ON "EnvelopeItemVersion"("envelopeItemId", "versionNumber");
CREATE INDEX "EnvelopeItemVersion_envelopeId_createdAt_idx" ON "EnvelopeItemVersion"("envelopeId", "createdAt");
CREATE INDEX "EnvelopeItemVersion_documentDataId_idx" ON "EnvelopeItemVersion"("documentDataId");

ALTER TABLE "EnvelopeItemVersion"
  ADD CONSTRAINT "EnvelopeItemVersion_envelopeId_fkey"
  FOREIGN KEY ("envelopeId") REFERENCES "Envelope"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "RecipientAttestation" (
  "id" TEXT NOT NULL,
  "organisationId" TEXT NOT NULL,
  "envelopeId" TEXT,
  "recipientEmailHash" TEXT NOT NULL,
  "attestationType" "RecipientAttestationType" NOT NULL,
  "provider" TEXT NOT NULL,
  "providerSessionRef" TEXT,
  "artifactSha256" TEXT,
  "verifiedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "expiresAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RecipientAttestation_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "RecipientAttestation_org_email_type_idx" ON "RecipientAttestation"("organisationId", "recipientEmailHash", "attestationType");
CREATE INDEX "RecipientAttestation_envelopeId_idx" ON "RecipientAttestation"("envelopeId");

ALTER TABLE "RecipientAttestation"
  ADD CONSTRAINT "RecipientAttestation_organisationId_fkey"
  FOREIGN KEY ("organisationId") REFERENCES "Organisation"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "RecipientAttestation"
  ADD CONSTRAINT "RecipientAttestation_envelopeId_fkey"
  FOREIGN KEY ("envelopeId") REFERENCES "Envelope"("id") ON DELETE SET NULL ON UPDATE CASCADE;
