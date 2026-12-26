-- CreateTable
CREATE TABLE "ConsumedRecipientOtp" (
    "id" TEXT NOT NULL,
    "digest" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConsumedRecipientOtp_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "ConsumedRecipientOtp_digest_key" ON "ConsumedRecipientOtp"("digest");

-- CreateIndex
CREATE INDEX "ConsumedRecipientOtp_expiresAt_idx" ON "ConsumedRecipientOtp"("expiresAt");
