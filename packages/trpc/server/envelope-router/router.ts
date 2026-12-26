import { router } from '../trpc';
import { createAttachmentRoute } from './attachment/create-attachment';
import { deleteAttachmentRoute } from './attachment/delete-attachment';
import { findAttachmentsRoute } from './attachment/find-attachments';
import { updateAttachmentRoute } from './attachment/update-attachment';
import { batchUseEnvelopeRoute } from './batch-use-envelope';
import { bulkCancelEnvelopesRoute } from './bulk-cancel-envelopes';
import { bulkDeleteEnvelopesRoute } from './bulk-delete-envelopes';
import { bulkMoveEnvelopesRoute } from './bulk-move-envelopes';
import { cancelEnvelopeRoute } from './cancel-envelope';
import { compileEnvelopeRoute } from './compile-envelope';
import { compileReplaceEnvelopeItemRoute } from './compile-replace-envelope-item';
import { createEnvelopeRoute } from './create-envelope';
import { createEnvelopeItemsRoute } from './create-envelope-items';
import { createEnvelopeRelationRoute } from './create-envelope-relation';
import { deleteEnvelopeRoute } from './delete-envelope';
import { deleteEnvelopeItemRoute } from './delete-envelope-item';
import { diffEnvelopeVersionsRoute } from './diff-envelope-versions';
import { distributeEnvelopeRoute } from './distribute-envelope';
import { downloadEnvelopeAuditLogPdfRoute } from './download-envelope-audit-log-pdf';
import { downloadEnvelopeCertificatePdfRoute } from './download-envelope-certificate-pdf';
import { downloadEnvelopeItemRoute } from './download-envelope-item';
import { duplicateEnvelopeRoute } from './duplicate-envelope';
import { createEnvelopeFieldsRoute } from './envelope-fields/create-envelope-fields';
import { deleteEnvelopeFieldRoute } from './envelope-fields/delete-envelope-field';
import { getEnvelopeFieldRoute } from './envelope-fields/get-envelope-field';
import { getEnvelopeFieldSignaturesRoute } from './envelope-fields/get-envelope-field-signatures';
import { updateEnvelopeFieldsRoute } from './envelope-fields/update-envelope-fields';
import { createEnvelopeRecipientsRoute } from './envelope-recipients/create-envelope-recipients';
import { deleteEnvelopeRecipientRoute } from './envelope-recipients/delete-envelope-recipient';
import { getEnvelopeRecipientRoute } from './envelope-recipients/get-envelope-recipient';
import { rejectEnvelopeRecipientOnBehalfOfRoute } from './envelope-recipients/reject-envelope-recipient-on-behalf-of';
import { reportRecipientRoute } from './envelope-recipients/report-recipient';
import { updateEnvelopeRecipientsRoute } from './envelope-recipients/update-envelope-recipients';
import { setEnvelopeScheduleRoute } from './envelope-schedule';
import { findEnvelopeAuditLogsRoute } from './find-envelope-audit-logs';
import { findEnvelopesRoute } from './find-envelopes';
import { getEditorEnvelopeRoute } from './get-editor-envelope';
import { getEnvelopeRoute } from './get-envelope';
import { getEnvelopeBatchRoute } from './get-envelope-batch';
import { getEnvelopeChangesRoute } from './get-envelope-changes';
import { getEnvelopeEngagementRoute } from './get-envelope-engagement';
import { getEnvelopeEvidenceBundleRoute } from './get-envelope-evidence-bundle';
import { getEnvelopeItemsRoute } from './get-envelope-items';
import { getEnvelopeItemsByTokenRoute } from './get-envelope-items-by-token';
import { getEnvelopeRelationsRoute } from './get-envelope-relations';
import { getEnvelopeRevisionCommentsRoute } from './get-envelope-revision-comments';
import { getEnvelopeSealProofRoute } from './get-envelope-seal-proof';
import { getEnvelopeSignerAttachmentsRoute } from './get-envelope-signer-attachments';
import { getEnvelopeStructuredValuesRoute } from './get-envelope-structured-values';
import { getEnvelopeVersionsRoute } from './get-envelope-versions';
import { getEnvelopesByIdsRoute } from './get-envelopes-by-ids';
import { issueStepUpReceiptRoute } from './issue-step-up-receipt';
import { reassignEnvelopeRecipientRoute } from './reassign-envelope-recipient';
import { recordEnvelopeEngagementRoute } from './record-envelope-engagement';
import { redistributeEnvelopeRoute } from './redistribute-envelope';
import { replaceEnvelopeItemPdfRoute } from './replace-envelope-item-pdf';
import { resolveEnvelopeRevisionCommentsRoute } from './resolve-envelope-revision-comments';
import { saveAsTemplateRoute } from './save-as-template';
import { setEnvelopeContentsRoute } from './set-envelope-contents';
import { setEnvelopeFieldsRoute } from './set-envelope-fields';
import { setEnvelopeLegalHoldRoute } from './set-envelope-legal-hold';
import { setEnvelopeRecipientsRoute } from './set-envelope-recipients';
import { getEnvelopeShredCertificateRoute, shredEnvelopeRoute } from './shred-envelope';
import { signEnvelopeFieldRoute } from './sign-envelope-field';
import { signingStatusEnvelopeRoute } from './signing-status-envelope';
import { submitEnvelopeRevisionCommentsRoute } from './submit-envelope-revision-comments';
import { updateEnvelopeRoute } from './update-envelope';
import { updateEnvelopeItemsRoute } from './update-envelope-items';
import { uploadEnvelopeContentImageRoute } from './upload-envelope-content-image';
import { useEnvelopeRoute } from './use-envelope';
import { verifyEnvelopeAuditChainRoute } from './verify-envelope-audit-chain';

/**
 * Note: The order of the routes is important for public API routes.
 *
 * Example: GET /envelope/attachment must appear before GET /envelope/:id
 */
export const envelopeRouter = router({
  attachment: {
    find: findAttachmentsRoute,
    create: createAttachmentRoute,
    update: updateAttachmentRoute,
    delete: deleteAttachmentRoute,
  },
  signerAttachment: {
    find: getEnvelopeSignerAttachmentsRoute,
  },
  item: {
    getMany: getEnvelopeItemsRoute,
    getManyByToken: getEnvelopeItemsByTokenRoute,
    createMany: createEnvelopeItemsRoute,
    updateMany: updateEnvelopeItemsRoute,
    delete: deleteEnvelopeItemRoute,
    download: downloadEnvelopeItemRoute,
    replacePdf: replaceEnvelopeItemPdfRoute,
    compileReplace: compileReplaceEnvelopeItemRoute,
  },
  recipient: {
    get: getEnvelopeRecipientRoute,
    createMany: createEnvelopeRecipientsRoute,
    updateMany: updateEnvelopeRecipientsRoute,
    delete: deleteEnvelopeRecipientRoute,
    set: setEnvelopeRecipientsRoute,
    report: reportRecipientRoute,
    rejectOnBehalfOf: rejectEnvelopeRecipientOnBehalfOfRoute,
    reassign: reassignEnvelopeRecipientRoute,
  },
  field: {
    get: getEnvelopeFieldRoute,
    getSignatures: getEnvelopeFieldSignaturesRoute,
    createMany: createEnvelopeFieldsRoute,
    updateMany: updateEnvelopeFieldsRoute,
    delete: deleteEnvelopeFieldRoute,
    set: setEnvelopeFieldsRoute,
    sign: signEnvelopeFieldRoute,
  },
  content: {
    set: setEnvelopeContentsRoute,
    uploadImage: uploadEnvelopeContentImageRoute,
  },
  find: findEnvelopesRoute,
  auditLog: {
    find: findEnvelopeAuditLogsRoute,
    downloadPdf: downloadEnvelopeAuditLogPdfRoute,
  },
  auditChain: {
    verify: verifyEnvelopeAuditChainRoute,
  },
  certificate: {
    downloadPdf: downloadEnvelopeCertificatePdfRoute,
  },
  sealProof: {
    get: getEnvelopeSealProofRoute,
  },
  evidenceBundle: {
    get: getEnvelopeEvidenceBundleRoute,
  },
  engagement: {
    record: recordEnvelopeEngagementRoute,
    get: getEnvelopeEngagementRoute,
  },
  changes: getEnvelopeChangesRoute,
  structuredValues: {
    get: getEnvelopeStructuredValuesRoute,
  },
  relation: {
    create: createEnvelopeRelationRoute,
    find: getEnvelopeRelationsRoute,
  },
  revisionComment: {
    submit: submitEnvelopeRevisionCommentsRoute,
    find: getEnvelopeRevisionCommentsRoute,
    resolve: resolveEnvelopeRevisionCommentsRoute,
  },
  versions: {
    get: getEnvelopeVersionsRoute,
    diff: diffEnvelopeVersionsRoute,
  },
  schedule: {
    set: setEnvelopeScheduleRoute,
  },
  legalHold: {
    set: setEnvelopeLegalHoldRoute,
  },
  shred: {
    execute: shredEnvelopeRoute,
    getCertificate: getEnvelopeShredCertificateRoute,
  },
  stepUp: {
    issueReceipt: issueStepUpReceiptRoute,
  },
  bulk: {
    move: bulkMoveEnvelopesRoute,
    delete: bulkDeleteEnvelopesRoute,
    cancel: bulkCancelEnvelopesRoute,
  },
  batch: {
    use: batchUseEnvelopeRoute,
    get: getEnvelopeBatchRoute,
  },
  editor: {
    get: getEditorEnvelopeRoute,
  },
  get: getEnvelopeRoute,
  getMany: getEnvelopesByIdsRoute,
  create: createEnvelopeRoute,
  compile: compileEnvelopeRoute,
  use: useEnvelopeRoute,
  update: updateEnvelopeRoute,
  delete: deleteEnvelopeRoute,
  cancel: cancelEnvelopeRoute,
  duplicate: duplicateEnvelopeRoute,
  saveAsTemplate: saveAsTemplateRoute,
  distribute: distributeEnvelopeRoute,
  redistribute: redistributeEnvelopeRoute,
  signingStatus: signingStatusEnvelopeRoute,
});
