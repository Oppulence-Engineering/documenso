-- CreateIndex
CREATE INDEX "WebhookCall_status_createdAt_idx" ON "WebhookCall"("status", "createdAt");

-- CreateIndex
CREATE INDEX "WebhookCall_webhookId_status_createdAt_idx" ON "WebhookCall"("webhookId", "status", "createdAt");
