import type { ContractTemplateId } from './catalog';

export type StructuredFieldValueEntry = {
  fieldId: string;
  externalId: string | null;
  groupId: string | null;
  type: string;
  value: string | boolean | string[] | null;
  typedValue?: Record<string, unknown> | null;
  redacted: boolean;
  valueSha256: string | null;
  recipientId: number;
  signedAt: string | null;
};

export type StructuredValuesPayload = {
  envelopeId: string;
  externalId: string | null;
  status: string;
  manifestSha256: string | null;
  metadata: Record<string, unknown> | null;
  values: StructuredFieldValueEntry[];
};

export type ExtractedLineItemRow = {
  itemKey: string;
  label: string;
  selected: boolean;
  quantity: number;
  unitAmountMinor: number;
  taxRateBps: number;
  lineSubtotalMinor: number;
  lineTaxMinor: number;
  lineTotalMinor: number;
};

export type ExtractedMsaData = {
  templateId: 'msa';
  envelopeId: string;
  status: string;
  effectiveDate: string | null;
  liabilityCapMinor: number | null;
  currency: string | null;
  governingLaw: string | null;
  paymentTermsDays: number | null;
  renewalNoticeDays: number | null;
  providerSignedAt: string | null;
  customerSignedAt: string | null;
  redactedExternalIds: string[];
};

export type ExtractedNdaData = {
  templateId: 'nda';
  envelopeId: string;
  status: string;
  effectiveDate: string | null;
  purpose: string | null;
  confidentialityTermYears: number | null;
  governingLaw: string | null;
  partyASignedAt: string | null;
  partyBSignedAt: string | null;
  redactedExternalIds: string[];
};

export type ExtractedSowData = {
  templateId: 'sow';
  envelopeId: string;
  status: string;
  sowNumber: string | null;
  parentMsaRef: string | null;
  currency: string | null;
  totalFeeMinor: number | null;
  purchaseOrderNumber: string | null;
  hasSupportingExhibit: boolean;
  providerSignedAt: string | null;
  customerSignedAt: string | null;
  redactedExternalIds: string[];
};

export type ExtractedOrderFormData = {
  templateId: 'order-form';
  envelopeId: string;
  status: string;
  orderNumber: string | null;
  currency: string | null;
  termMonths: number | null;
  billingFrequency: string | null;
  discountPercent: number | null;
  billingContactEmail: string | null;
  subtotalMinor: number | null;
  taxTotalMinor: number | null;
  grandTotalMinor: number | null;
  netTotalMinor: number | null;
  selectedItems: ExtractedLineItemRow[];
  providerSignedAt: string | null;
  customerSignedAt: string | null;
  redactedExternalIds: string[];
};

export type ExtractedW9AchData = {
  templateId: 'w9-ach';
  envelopeId: string;
  status: string;
  vendorLegalName: string | null;
  taxId: string | null;
  achRoutingNumber: string | null;
  isInternationalWire: boolean;
  iban: string | null;
  hasBankVerificationExhibit: boolean;
  vendorSignedAt: string | null;
  redactedExternalIds: string[];
};

export type ExtractedProposalData = {
  templateId: 'proposal';
  envelopeId: string;
  status: string;
  proposalNumber: string | null;
  proposalTitle: string | null;
  currency: string | null;
  billingFrequency: string | null;
  validUntilDate: string | null;
  discountPercent: number | null;
  billingContactEmail: string | null;
  purchaseOrderNumber: string | null;
  subtotalMinor: number | null;
  taxTotalMinor: number | null;
  grandTotalMinor: number | null;
  netTotalMinor: number | null;
  selectedItems: ExtractedLineItemRow[];
  providerSignedAt: string | null;
  prospectSignedAt: string | null;
  redactedExternalIds: string[];
};

export type ExtractedContractDataMap = {
  msa: ExtractedMsaData;
  nda: ExtractedNdaData;
  sow: ExtractedSowData;
  'order-form': ExtractedOrderFormData;
  'w9-ach': ExtractedW9AchData;
  proposal: ExtractedProposalData;
};

const indexByExternalId = (values: readonly StructuredFieldValueEntry[]): Map<string, StructuredFieldValueEntry> => {
  const map = new Map<string, StructuredFieldValueEntry>();

  for (const entry of values) {
    if (entry.externalId) {
      map.set(entry.externalId, entry);
    }
  }

  return map;
};

const readString = (entry?: StructuredFieldValueEntry): string | null => {
  if (!entry || entry.redacted) {
    return null;
  }

  if (typeof entry.value === 'string') {
    const trimmed = entry.value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }

  return null;
};

const readMinorAmount = (entry?: StructuredFieldValueEntry): number | null => {
  if (!entry || entry.redacted) {
    return null;
  }

  const typedMinor = entry.typedValue?.amountMinor;

  if (typeof typedMinor === 'number' && Number.isSafeInteger(typedMinor)) {
    return typedMinor;
  }

  if (typeof entry.value === 'string' && /^-?\d+$/.test(entry.value.trim())) {
    const parsed = Number(entry.value.trim());
    return Number.isSafeInteger(parsed) ? parsed : null;
  }

  return null;
};

const readNumeric = (entry?: StructuredFieldValueEntry): number | null => {
  if (!entry || entry.redacted) {
    return null;
  }

  const typedNumeric = entry.typedValue?.numericValue ?? entry.typedValue?.value;

  if (typeof typedNumeric === 'number' && Number.isFinite(typedNumeric)) {
    return typedNumeric;
  }

  if (typeof entry.value === 'string' && entry.value.trim() !== '') {
    const parsed = Number(entry.value.trim());
    return Number.isFinite(parsed) ? parsed : null;
  }

  return null;
};

const readBoolean = (entry?: StructuredFieldValueEntry): boolean => {
  if (!entry || entry.redacted) {
    return false;
  }

  if (typeof entry.value === 'boolean') {
    return entry.value;
  }

  if (typeof entry.value === 'string') {
    const normalized = entry.value.trim().toLowerCase();
    return normalized === 'true' || normalized === '1' || normalized === 'yes' || normalized === 'checked';
  }

  return false;
};

const metaString = (meta: Record<string, unknown> | null, key: string): string | null => {
  const value = meta?.[key];
  return typeof value === 'string' ? value : null;
};

const metaNumber = (meta: Record<string, unknown> | null, key: string): number | null => {
  const value = meta?.[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
};

const parseLineItems = (entry?: StructuredFieldValueEntry) => {
  const source =
    entry?.typedValue && entry.typedValue.kind === 'line_item_table'
      ? entry.typedValue
      : (() => {
          if (typeof entry?.value !== 'string') {
            return null;
          }

          try {
            const parsed = JSON.parse(entry.value) as Record<string, unknown>;
            return parsed && parsed.kind === 'line_item_table' ? parsed : null;
          } catch {
            return null;
          }
        })();

  if (!source) {
    return {
      currency: null as string | null,
      subtotalMinor: null as number | null,
      taxTotalMinor: null as number | null,
      grandTotalMinor: null as number | null,
      selectedItems: [] as ExtractedLineItemRow[],
    };
  }

  const rawItems = Array.isArray(source.items) ? source.items : [];
  const selectedItems: ExtractedLineItemRow[] = [];

  for (const item of rawItems) {
    if (!item || typeof item !== 'object') {
      continue;
    }

    const row = item as Record<string, unknown>;

    if (row.selected !== true || typeof row.itemKey !== 'string' || typeof row.label !== 'string') {
      continue;
    }

    selectedItems.push({
      itemKey: row.itemKey,
      label: row.label,
      selected: true,
      quantity: typeof row.quantity === 'number' ? row.quantity : 0,
      unitAmountMinor: typeof row.unitAmountMinor === 'number' ? row.unitAmountMinor : 0,
      taxRateBps: typeof row.taxRateBps === 'number' ? row.taxRateBps : 0,
      lineSubtotalMinor: typeof row.lineSubtotalMinor === 'number' ? row.lineSubtotalMinor : 0,
      lineTaxMinor: typeof row.lineTaxMinor === 'number' ? row.lineTaxMinor : 0,
      lineTotalMinor: typeof row.lineTotalMinor === 'number' ? row.lineTotalMinor : 0,
    });
  }

  return {
    currency: typeof source.currency === 'string' ? source.currency : null,
    subtotalMinor: typeof source.subtotalMinor === 'number' ? source.subtotalMinor : null,
    taxTotalMinor: typeof source.taxTotalMinor === 'number' ? source.taxTotalMinor : null,
    grandTotalMinor: typeof source.grandTotalMinor === 'number' ? source.grandTotalMinor : null,
    selectedItems,
  };
};

/**
 * Extracts strictly typed domain data from Documenso's
 * `GET /api/v2/envelope/{envelopeId}/structured-values` response for any of the 5
 * canonical Typst contract templates.
 */
export const extractContractStructuredData = <T extends ContractTemplateId>(
  templateId: T,
  payload: StructuredValuesPayload,
): ExtractedContractDataMap[T] => {
  const byId = indexByExternalId(payload.values);
  const redactedExternalIds = payload.values
    .filter((entry) => entry.redacted && entry.externalId)
    .map((entry) => entry.externalId as string);
  const meta = payload.metadata;

  switch (templateId) {
    case 'msa':
      return {
        templateId: 'msa',
        envelopeId: payload.envelopeId,
        status: payload.status,
        effectiveDate: readString(byId.get('msa.effective_date')) ?? metaString(meta, 'effectiveDate'),
        liabilityCapMinor:
          readMinorAmount(byId.get('msa.liability_cap_minor')) ?? metaNumber(meta, 'liabilityCapMinor'),
        currency:
          (typeof byId.get('msa.liability_cap_minor')?.typedValue?.currency === 'string'
            ? (byId.get('msa.liability_cap_minor')?.typedValue?.currency as string)
            : null) ?? metaString(meta, 'currency'),
        governingLaw: metaString(meta, 'governingLaw'),
        paymentTermsDays: metaNumber(meta, 'paymentTermsDays'),
        renewalNoticeDays: metaNumber(meta, 'renewalNoticeDays'),
        providerSignedAt: byId.get('msa.provider_signature')?.signedAt ?? null,
        customerSignedAt: byId.get('msa.customer_signature')?.signedAt ?? null,
        redactedExternalIds,
      } as ExtractedContractDataMap[T];

    case 'nda':
      return {
        templateId: 'nda',
        envelopeId: payload.envelopeId,
        status: payload.status,
        effectiveDate: readString(byId.get('nda.effective_date')) ?? metaString(meta, 'effectiveDate'),
        purpose: metaString(meta, 'purpose'),
        confidentialityTermYears: metaNumber(meta, 'confidentialityTermYears'),
        governingLaw: metaString(meta, 'governingLaw'),
        partyASignedAt: byId.get('nda.party_a_signature')?.signedAt ?? null,
        partyBSignedAt: byId.get('nda.party_b_signature')?.signedAt ?? null,
        redactedExternalIds,
      } as ExtractedContractDataMap[T];

    case 'sow':
      return {
        templateId: 'sow',
        envelopeId: payload.envelopeId,
        status: payload.status,
        sowNumber: metaString(meta, 'sowNumber'),
        parentMsaRef: metaString(meta, 'parentMsaRef'),
        currency: metaString(meta, 'currency'),
        totalFeeMinor: readMinorAmount(byId.get('sow.total_fee_minor')) ?? metaNumber(meta, 'totalFeeMinor'),
        purchaseOrderNumber: readString(byId.get('sow.purchase_order_number')),
        hasSupportingExhibit: Boolean(readString(byId.get('sow.supporting_exhibit'))),
        providerSignedAt: byId.get('sow.provider_signature')?.signedAt ?? null,
        customerSignedAt: byId.get('sow.customer_signature')?.signedAt ?? null,
        redactedExternalIds,
      } as ExtractedContractDataMap[T];

    case 'order-form': {
      const table = parseLineItems(byId.get('order.line_items'));

      return {
        templateId: 'order-form',
        envelopeId: payload.envelopeId,
        status: payload.status,
        orderNumber: metaString(meta, 'orderNumber'),
        currency: table.currency ?? metaString(meta, 'currency'),
        termMonths: metaNumber(meta, 'termMonths'),
        billingFrequency: metaString(meta, 'billingFrequency'),
        discountPercent: readNumeric(byId.get('order.discount_percent')) ?? metaNumber(meta, 'discountPercent'),
        billingContactEmail: readString(byId.get('order.billing_contact_email')),
        subtotalMinor: table.subtotalMinor,
        taxTotalMinor: table.taxTotalMinor,
        grandTotalMinor: table.grandTotalMinor,
        netTotalMinor: readMinorAmount(byId.get('order.net_total_minor')) ?? table.grandTotalMinor,
        selectedItems: table.selectedItems,
        providerSignedAt: byId.get('order.provider_signature')?.signedAt ?? null,
        customerSignedAt: byId.get('order.customer_signature')?.signedAt ?? null,
        redactedExternalIds,
      } as ExtractedContractDataMap[T];
    }

    case 'w9-ach':
      return {
        templateId: 'w9-ach',
        envelopeId: payload.envelopeId,
        status: payload.status,
        vendorLegalName: metaString(meta, 'vendorLegalName'),
        taxId: readString(byId.get('w9.tax_id')),
        achRoutingNumber: readString(byId.get('w9.ach_routing_number')),
        isInternationalWire: readBoolean(byId.get('w9.is_international_wire')),
        iban: readString(byId.get('w9.iban')),
        hasBankVerificationExhibit: Boolean(readString(byId.get('w9.bank_verification_exhibit'))),
        vendorSignedAt: byId.get('w9.vendor_signature')?.signedAt ?? null,
        redactedExternalIds,
      } as ExtractedContractDataMap[T];

    case 'proposal': {
      const table = parseLineItems(byId.get('proposal.packages'));

      return {
        templateId: 'proposal',
        envelopeId: payload.envelopeId,
        status: payload.status,
        proposalNumber: metaString(meta, 'proposalNumber'),
        proposalTitle: metaString(meta, 'proposalTitle'),
        currency: table.currency ?? metaString(meta, 'currency'),
        billingFrequency: metaString(meta, 'billingFrequency'),
        validUntilDate: readString(byId.get('proposal.valid_until_date')) ?? metaString(meta, 'validUntilDate'),
        discountPercent: readNumeric(byId.get('proposal.discount_percent')) ?? metaNumber(meta, 'discountPercent'),
        billingContactEmail: readString(byId.get('proposal.billing_contact_email')),
        purchaseOrderNumber: readString(byId.get('proposal.purchase_order_number')),
        subtotalMinor: table.subtotalMinor,
        taxTotalMinor: table.taxTotalMinor,
        grandTotalMinor: table.grandTotalMinor,
        netTotalMinor: readMinorAmount(byId.get('proposal.net_total_minor')) ?? table.grandTotalMinor,
        selectedItems: table.selectedItems,
        providerSignedAt: byId.get('proposal.provider_signature')?.signedAt ?? null,
        prospectSignedAt: byId.get('proposal.prospect_signature')?.signedAt ?? null,
        redactedExternalIds,
      } as ExtractedContractDataMap[T];
    }
    default:
      throw new Error(`Unknown contract template ID: ${String(templateId)}`);
  }
};
