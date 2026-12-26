import { z } from 'zod';

import { escapeTypstContent, formatMinorUnitsDisplay } from './escape';

export type ContractTemplateId = 'msa' | 'nda' | 'sow' | 'order-form' | 'w9-ach' | 'proposal';

export type NormalizedFieldBbox = {
  /** Normalized horizontal origin in [0..1] (0 = left edge, 1 = right edge). */
  x: number;
  /** Normalized vertical origin in [0..1] (0 = top edge, 1 = bottom edge). */
  y: number;
  /** Normalized width in (0..1]. */
  w: number;
  /** Normalized height in (0..1]. */
  h: number;
};

export type ContractTemplateFieldSpec = {
  externalId: string;
  recipientRole: 'provider' | 'counterparty';
  type: 'SIGNATURE' | 'NAME' | 'DATE' | 'TEXT' | 'NUMBER' | 'CHECKBOX' | 'FILE';
  page: number;
  bbox: NormalizedFieldBbox;
  required: boolean;
  label: string;
  fieldMeta?: Record<string, unknown>;
};

export type RenderedContractTemplate = {
  templateId: ContractTemplateId;
  templateVersion: '1.0';
  title: string;
  typstSource: string;
  fields: ContractTemplateFieldSpec[];
  metadata: Record<string, unknown>;
};

const ZPartySchema = z.object({
  legalName: z.string().min(1).max(200),
  address: z.string().min(1).max(400),
  signerName: z.string().min(1).max(200),
  signerTitle: z.string().min(1).max(200).optional(),
  signerEmail: z.string().email(),
});

export const ZMsaTemplateInputSchema = z.object({
  provider: ZPartySchema,
  customer: ZPartySchema,
  effectiveDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  governingLaw: z.string().min(1).max(120),
  paymentTermsDays: z.number().int().min(0).max(180).default(30),
  liabilityCapMinor: z.number().int().min(0),
  currency: z
    .string()
    .regex(/^[A-Z]{3}$/)
    .default('USD'),
  renewalNoticeDays: z.number().int().min(1).max(365).default(30),
});

export type MsaTemplateInput = z.infer<typeof ZMsaTemplateInputSchema>;

export const ZNdaTemplateInputSchema = z.object({
  disclosingParty: ZPartySchema,
  receivingParty: ZPartySchema,
  effectiveDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  purpose: z.string().min(1).max(500),
  confidentialityTermYears: z.number().int().min(1).max(20).default(3),
  governingLaw: z.string().min(1).max(120),
});

export type NdaTemplateInput = z.infer<typeof ZNdaTemplateInputSchema>;

export const ZSowTemplateInputSchema = z.object({
  provider: ZPartySchema,
  customer: ZPartySchema,
  sowNumber: z.string().min(1).max(64),
  parentMsaRef: z.string().min(1).max(128),
  startDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  endDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  currency: z
    .string()
    .regex(/^[A-Z]{3}$/)
    .default('USD'),
  totalFeeMinor: z.number().int().min(0),
  deliverables: z
    .array(
      z.object({
        name: z.string().min(1).max(200),
        description: z.string().min(1).max(500),
        dueDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
        milestoneFeeMinor: z.number().int().min(0),
      }),
    )
    .min(1)
    .max(50),
});

export type SowTemplateInput = z.infer<typeof ZSowTemplateInputSchema>;

export const ZOrderFormLineItemSchema = z.object({
  itemKey: z
    .string()
    .regex(/^[A-Za-z0-9_.-]+$/)
    .min(1)
    .max(64),
  label: z.string().min(1).max(200),
  unitAmountMinor: z.number().int().min(0),
  selectable: z.boolean().default(true),
  selectedDefault: z.boolean().default(true),
  quantityEditable: z.boolean().default(true),
  defaultQty: z.number().int().min(0).default(1),
  minQty: z.number().int().min(0).default(1),
  maxQty: z.number().int().min(1).default(500),
  taxRateBps: z.number().int().min(0).max(10_000).default(0),
});

export const ZOrderFormTemplateInputSchema = z.object({
  provider: ZPartySchema,
  customer: ZPartySchema,
  orderNumber: z.string().min(1).max(64),
  effectiveDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  termMonths: z.number().int().min(1).max(120).default(12),
  currency: z
    .string()
    .regex(/^[A-Z]{3}$/)
    .default('USD'),
  billingFrequency: z.enum(['monthly', 'quarterly', 'annual']).default('annual'),
  discountPercent: z.number().min(0).max(100).default(0),
  lineItems: z.array(ZOrderFormLineItemSchema).min(1).max(100),
});

export type OrderFormTemplateInput = z.infer<typeof ZOrderFormTemplateInputSchema>;

export const ZW9AchTemplateInputSchema = z.object({
  requesterLegalName: z.string().min(1).max(200),
  vendorLegalName: z.string().min(1).max(200),
  vendorEmail: z.string().email(),
  effectiveDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  defaultCurrency: z
    .string()
    .regex(/^[A-Z]{3}$/)
    .default('USD'),
  allowInternationalWire: z.boolean().default(true),
});

export type W9AchTemplateInput = z.infer<typeof ZW9AchTemplateInputSchema>;

export const ZProposalTimelineItemSchema = z.object({
  phase: z.string().min(1).max(120),
  description: z.string().min(1).max(400),
  targetDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
});

export const ZProposalTemplateInputSchema = z.object({
  provider: ZPartySchema,
  prospect: ZPartySchema,
  proposalNumber: z.string().min(1).max(64),
  proposalTitle: z.string().min(1).max(200),
  executiveSummary: z.string().min(1).max(2000),
  effectiveDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  validUntilDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  currency: z
    .string()
    .regex(/^[A-Z]{3}$/)
    .default('USD'),
  billingFrequency: z.enum(['one_time', 'monthly', 'quarterly', 'annual']).default('annual'),
  discountPercent: z.number().min(0).max(100).default(0),
  scopeHighlights: z.array(z.string().min(1).max(400)).min(1).max(25),
  timeline: z.array(ZProposalTimelineItemSchema).max(25).default([]),
  packages: z.array(ZOrderFormLineItemSchema).min(1).max(100),
  paymentScheduleSummary: z.string().min(1).max(1000).default('Net 30 upon proposal acceptance.'),
  legalTermsSummary: z
    .string()
    .min(1)
    .max(2000)
    .default('Subject to Provider Master Services Agreement and standard commercial terms.'),
});

export type ProposalTemplateInput = z.infer<typeof ZProposalTemplateInputSchema>;

export type ContractTemplateInputMap = {
  msa: MsaTemplateInput;
  nda: NdaTemplateInput;
  sow: SowTemplateInput;
  'order-form': OrderFormTemplateInput;
  'w9-ach': W9AchTemplateInput;
  proposal: ProposalTemplateInput;
};

const TYPST_BASE_HEADER = `#set page(paper: "us-letter", margin: (x: 0.85in, y: 0.8in))
#set text(size: 10pt)
#set par(justify: true, leading: 0.65em)
`;

const renderMsaTemplate = (rawInput: MsaTemplateInput): RenderedContractTemplate => {
  const input = ZMsaTemplateInputSchema.parse(rawInput);
  const capDisplay = formatMinorUnitsDisplay(input.liabilityCapMinor, input.currency);

  const typstSource = `${TYPST_BASE_HEADER}
= Master Services Agreement

*Effective Date:* ${escapeTypstContent(input.effectiveDate)} \\
*Provider:* ${escapeTypstContent(input.provider.legalName)} (${escapeTypstContent(input.provider.address)}) \\
*Customer:* ${escapeTypstContent(input.customer.legalName)} (${escapeTypstContent(input.customer.address)})

== 1. Scope of Services
Provider will deliver the software and professional services specified in one or more executed Order Forms or Statements of Work referencing this Master Services Agreement.

== 2. Fees and Payment Terms
Undisputed invoices are due Net ${input.paymentTermsDays} days from invoice date in ${escapeTypstContent(input.currency)}.

== 3. Term and Renewal Notice
Either party may elect non-renewal by delivering written notice at least ${input.renewalNoticeDays} days prior to the end of the then-current term.

== 4. Limitation of Liability
Except for excluded claims, each party's aggregate cumulative liability under this Agreement will not exceed *${escapeTypstContent(capDisplay)}*.

== 5. Governing Law
This Agreement is governed by the laws of *${escapeTypstContent(input.governingLaw)}*, without regard to conflict-of-laws rules.

#v(24pt)
*Execution Blocks*
#grid(
  columns: (1fr, 1fr),
  gutter: 24pt,
  [*${escapeTypstContent(input.provider.legalName)}*\\ Signer: ${escapeTypstContent(input.provider.signerName)}\\ #v(48pt) Date:],
  [*${escapeTypstContent(input.customer.legalName)}*\\ Signer: ${escapeTypstContent(input.customer.signerName)}\\ #v(48pt) Date:],
)
`;

  const fields: ContractTemplateFieldSpec[] = [
    {
      externalId: 'msa.effective_date',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.25, y: 0.14, w: 0.22, h: 0.035 },
      required: true,
      label: 'Effective Date',
      fieldMeta: {
        typedField: {
          kind: 'iso_date',
        },
        readOnly: true,
        text: input.effectiveDate,
      },
    },
    {
      externalId: 'msa.liability_cap_minor',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.62, y: 0.45, w: 0.25, h: 0.035 },
      required: true,
      label: 'Liability Cap',
      fieldMeta: {
        typedField: {
          kind: 'currency_minor',
          currency: input.currency,
        },
        readOnly: true,
        text: String(input.liabilityCapMinor),
      },
    },
    {
      externalId: 'msa.provider_signature',
      recipientRole: 'provider',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.1, y: 0.72, w: 0.34, h: 0.07 },
      required: true,
      label: 'Provider Signature',
    },
    {
      externalId: 'msa.provider_signed_date',
      recipientRole: 'provider',
      type: 'DATE',
      page: 1,
      bbox: { x: 0.1, y: 0.81, w: 0.24, h: 0.035 },
      required: true,
      label: 'Provider Signed Date',
    },
    {
      externalId: 'msa.customer_signature',
      recipientRole: 'counterparty',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.54, y: 0.72, w: 0.34, h: 0.07 },
      required: true,
      label: 'Customer Signature',
    },
    {
      externalId: 'msa.customer_signed_date',
      recipientRole: 'counterparty',
      type: 'DATE',
      page: 1,
      bbox: { x: 0.54, y: 0.81, w: 0.24, h: 0.035 },
      required: true,
      label: 'Customer Signed Date',
    },
  ];

  return {
    templateId: 'msa',
    templateVersion: '1.0',
    title: `Master Services Agreement - ${input.customer.legalName}`,
    typstSource,
    fields,
    metadata: {
      templateId: 'msa',
      templateVersion: '1.0',
      effectiveDate: input.effectiveDate,
      governingLaw: input.governingLaw,
      paymentTermsDays: input.paymentTermsDays,
      renewalNoticeDays: input.renewalNoticeDays,
      liabilityCapMinor: input.liabilityCapMinor,
      currency: input.currency,
    },
  };
};

const renderNdaTemplate = (rawInput: NdaTemplateInput): RenderedContractTemplate => {
  const input = ZNdaTemplateInputSchema.parse(rawInput);

  const typstSource = `${TYPST_BASE_HEADER}
= Mutual Non-Disclosure Agreement

*Effective Date:* ${escapeTypstContent(input.effectiveDate)} \\
*Party A:* ${escapeTypstContent(input.disclosingParty.legalName)} (${escapeTypstContent(input.disclosingParty.address)}) \\
*Party B:* ${escapeTypstContent(input.receivingParty.legalName)} (${escapeTypstContent(input.receivingParty.address)})

== 1. Permitted Purpose
The parties wish to exchange Confidential Information solely to evaluate and execute: *${escapeTypstContent(input.purpose)}*.

== 2. Confidentiality Obligations & Term
Each receiving party will protect the disclosing party's Confidential Information using at least reasonable care for *${input.confidentialityTermYears} years* from the Effective Date.

== 3. Governing Law
This Agreement is governed by the laws of *${escapeTypstContent(input.governingLaw)}*.

#v(24pt)
#grid(
  columns: (1fr, 1fr),
  gutter: 24pt,
  [*${escapeTypstContent(input.disclosingParty.legalName)}*\\ ${escapeTypstContent(input.disclosingParty.signerName)}\\ #v(48pt) Date:],
  [*${escapeTypstContent(input.receivingParty.legalName)}*\\ ${escapeTypstContent(input.receivingParty.signerName)}\\ #v(48pt) Date:],
)
`;

  const fields: ContractTemplateFieldSpec[] = [
    {
      externalId: 'nda.effective_date',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.25, y: 0.14, w: 0.22, h: 0.035 },
      required: true,
      label: 'Effective Date',
      fieldMeta: {
        typedField: {
          kind: 'iso_date',
        },
        readOnly: true,
        text: input.effectiveDate,
      },
    },
    {
      externalId: 'nda.party_a_signature',
      recipientRole: 'provider',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.1, y: 0.65, w: 0.34, h: 0.07 },
      required: true,
      label: 'Party A Signature',
    },
    {
      externalId: 'nda.party_a_signed_date',
      recipientRole: 'provider',
      type: 'DATE',
      page: 1,
      bbox: { x: 0.1, y: 0.74, w: 0.24, h: 0.035 },
      required: true,
      label: 'Party A Signed Date',
    },
    {
      externalId: 'nda.party_b_signature',
      recipientRole: 'counterparty',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.54, y: 0.65, w: 0.34, h: 0.07 },
      required: true,
      label: 'Party B Signature',
    },
    {
      externalId: 'nda.party_b_signed_date',
      recipientRole: 'counterparty',
      type: 'DATE',
      page: 1,
      bbox: { x: 0.54, y: 0.74, w: 0.24, h: 0.035 },
      required: true,
      label: 'Party B Signed Date',
    },
  ];

  return {
    templateId: 'nda',
    templateVersion: '1.0',
    title: `Mutual NDA - ${input.receivingParty.legalName}`,
    typstSource,
    fields,
    metadata: {
      templateId: 'nda',
      templateVersion: '1.0',
      effectiveDate: input.effectiveDate,
      purpose: input.purpose,
      confidentialityTermYears: input.confidentialityTermYears,
      governingLaw: input.governingLaw,
    },
  };
};

const renderSowTemplate = (rawInput: SowTemplateInput): RenderedContractTemplate => {
  const input = ZSowTemplateInputSchema.parse(rawInput);

  const deliverableRows = input.deliverables
    .map(
      (item) =>
        `  [${escapeTypstContent(item.name)}], [${escapeTypstContent(item.description)}], [${escapeTypstContent(item.dueDate)}], [${escapeTypstContent(formatMinorUnitsDisplay(item.milestoneFeeMinor, input.currency))}],`,
    )
    .join('\n');

  const typstSource = `${TYPST_BASE_HEADER}
= Statement of Work (${escapeTypstContent(input.sowNumber)})

*Parent MSA Reference:* ${escapeTypstContent(input.parentMsaRef)} \\
*Provider:* ${escapeTypstContent(input.provider.legalName)} \\
*Customer:* ${escapeTypstContent(input.customer.legalName)} \\
*Engagement Window:* ${escapeTypstContent(input.startDate)} through ${escapeTypstContent(input.endDate)} \\
*Total SOW Fee:* ${escapeTypstContent(formatMinorUnitsDisplay(input.totalFeeMinor, input.currency))}

== Deliverables & Milestones
#table(
  columns: (1.4fr, 2.2fr, 0.9fr, 1fr),
  [*Deliverable*], [*Description*], [*Due Date*], [*Fee*],
${deliverableRows}
)

== Supporting Technical Exhibit (Optional)
Counterparty may attach a technical specification or purchase order exhibit inline during signing.

#v(20pt)
#grid(
  columns: (1fr, 1fr),
  gutter: 24pt,
  [*${escapeTypstContent(input.provider.legalName)}*\\ ${escapeTypstContent(input.provider.signerName)}\\ #v(48pt) Date:],
  [*${escapeTypstContent(input.customer.legalName)}*\\ ${escapeTypstContent(input.customer.signerName)}\\ #v(48pt) Date:],
)
`;

  const fields: ContractTemplateFieldSpec[] = [
    {
      externalId: 'sow.total_fee_minor',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.62, y: 0.22, w: 0.24, h: 0.035 },
      required: true,
      label: 'Total SOW Fee',
      fieldMeta: {
        typedField: {
          kind: 'currency_minor',
          currency: input.currency,
        },
        readOnly: true,
        text: String(input.totalFeeMinor),
      },
    },
    {
      externalId: 'sow.purchase_order_number',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.1, y: 0.62, w: 0.35, h: 0.038 },
      required: false,
      label: 'Customer Purchase Order Number',
    },
    {
      externalId: 'sow.supporting_exhibit',
      recipientRole: 'counterparty',
      type: 'FILE',
      page: 1,
      bbox: { x: 0.54, y: 0.62, w: 0.35, h: 0.045 },
      required: false,
      label: 'Supporting Exhibit (PDF/PNG/JPEG)',
      fieldMeta: {
        mergeAsExhibit: true,
        maxSizeBytes: 15 * 1024 * 1024,
      },
    },
    {
      externalId: 'sow.provider_signature',
      recipientRole: 'provider',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.1, y: 0.74, w: 0.34, h: 0.07 },
      required: true,
      label: 'Provider Signature',
    },
    {
      externalId: 'sow.customer_signature',
      recipientRole: 'counterparty',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.54, y: 0.74, w: 0.34, h: 0.07 },
      required: true,
      label: 'Customer Signature',
    },
  ];

  return {
    templateId: 'sow',
    templateVersion: '1.0',
    title: `Statement of Work ${input.sowNumber} - ${input.customer.legalName}`,
    typstSource,
    fields,
    metadata: {
      templateId: 'sow',
      templateVersion: '1.0',
      sowNumber: input.sowNumber,
      parentMsaRef: input.parentMsaRef,
      startDate: input.startDate,
      endDate: input.endDate,
      currency: input.currency,
      totalFeeMinor: input.totalFeeMinor,
      deliverableCount: input.deliverables.length,
    },
  };
};

const renderOrderFormTemplate = (rawInput: OrderFormTemplateInput): RenderedContractTemplate => {
  const input = ZOrderFormTemplateInputSchema.parse(rawInput);

  const lineRows = input.lineItems
    .map(
      (row) =>
        `  [${escapeTypstContent(row.label)}], [${row.defaultQty}], [${escapeTypstContent(formatMinorUnitsDisplay(row.unitAmountMinor, input.currency))}], [${(row.taxRateBps / 100).toFixed(2)}\\%],`,
    )
    .join('\n');

  const typstSource = `${TYPST_BASE_HEADER}
= Commercial Order Form (${escapeTypstContent(input.orderNumber)})

*Effective Date:* ${escapeTypstContent(input.effectiveDate)} \\
*Initial Term:* ${input.termMonths} months (${escapeTypstContent(input.billingFrequency)} billing) \\
*Provider:* ${escapeTypstContent(input.provider.legalName)} \\
*Customer:* ${escapeTypstContent(input.customer.legalName)}

== Interactive Commercial Schedule
Signers may toggle optional add-ons and adjust licensed quantities within contracted bounds. Final totals are recomputed authoritatively on the server before cryptographic sealing.

#table(
  columns: (2.2fr, 0.7fr, 1.1fr, 0.8fr),
  [*SKU / Description*], [*Default Qty*], [*Unit Price*], [*Tax*],
${lineRows}
)

*Negotiated Discount:* ${input.discountPercent}\\%

#v(24pt)
#grid(
  columns: (1fr, 1fr),
  gutter: 24pt,
  [*${escapeTypstContent(input.provider.legalName)}*\\ ${escapeTypstContent(input.provider.signerName)}\\ #v(48pt) Date:],
  [*${escapeTypstContent(input.customer.legalName)}*\\ ${escapeTypstContent(input.customer.signerName)}\\ #v(48pt) Date:],
)
`;

  const fields: ContractTemplateFieldSpec[] = [
    {
      externalId: 'order.line_items',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.08, y: 0.34, w: 0.84, h: 0.18 },
      required: true,
      label: 'Commercial Line Items',
      fieldMeta: {
        lineItemTable: {
          currency: input.currency,
          rows: input.lineItems.map((item) => ({
            itemKey: item.itemKey,
            label: item.label,
            unitAmountMinor: item.unitAmountMinor,
            currency: input.currency,
            selectable: item.selectable,
            selectedDefault: item.selectedDefault,
            quantityEditable: item.quantityEditable,
            defaultQty: item.defaultQty,
            minQty: item.minQty,
            maxQty: item.maxQty,
            taxRateBps: item.taxRateBps,
          })),
        },
      },
    },
    {
      externalId: 'order.discount_percent',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.1, y: 0.55, w: 0.24, h: 0.035 },
      required: true,
      label: 'Discount Percentage',
      fieldMeta: {
        typedField: {
          kind: 'percentage',
        },
        readOnly: true,
        text: String(input.discountPercent),
      },
    },
    {
      externalId: 'order.billing_contact_email',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.38, y: 0.55, w: 0.32, h: 0.035 },
      required: true,
      label: 'Billing Contact Email',
    },
    {
      externalId: 'order.net_total_minor',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.72, y: 0.55, w: 0.2, h: 0.035 },
      required: true,
      label: 'Computed Net Total',
      fieldMeta: {
        formula: {
          expression: 'round(order_line_items * (1 - order_discount_percent / 100))',
          currency: input.currency,
        },
        readOnly: true,
      },
    },
    {
      externalId: 'order.provider_signature',
      recipientRole: 'provider',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.1, y: 0.72, w: 0.34, h: 0.07 },
      required: true,
      label: 'Provider Signature',
    },
    {
      externalId: 'order.customer_signature',
      recipientRole: 'counterparty',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.54, y: 0.72, w: 0.34, h: 0.07 },
      required: true,
      label: 'Customer Signature',
    },
  ];

  return {
    templateId: 'order-form',
    templateVersion: '1.0',
    title: `Order Form ${input.orderNumber} - ${input.customer.legalName}`,
    typstSource,
    fields,
    metadata: {
      templateId: 'order-form',
      templateVersion: '1.0',
      orderNumber: input.orderNumber,
      effectiveDate: input.effectiveDate,
      termMonths: input.termMonths,
      currency: input.currency,
      billingFrequency: input.billingFrequency,
      discountPercent: input.discountPercent,
    },
  };
};

const renderW9AchTemplate = (rawInput: ZW9AchTemplateInput): RenderedContractTemplate => {
  const input = ZW9AchTemplateInputSchema.parse(rawInput);

  const typstSource = `${TYPST_BASE_HEADER}
= Vendor Tax (W-9) & ACH Settlement Authorization

*Requesting Organisation:* ${escapeTypstContent(input.requesterLegalName)} \\
*Vendor Legal Name:* ${escapeTypstContent(input.vendorLegalName)} \\
*Date:* ${escapeTypstContent(input.effectiveDate)}

== 1. Tax Identification Certification
Under penalties of perjury, the undersigned certifies that the Taxpayer Identification Number (TIN/EIN) provided below is correct and belongs to the named legal entity.

== 2. ACH / Wire Settlement Instructions
Vendor authorizes electronic disbursement/settlement in ${escapeTypstContent(input.defaultCurrency)} to the validated routing and account details entered below.

== 3. Supporting Verification Exhibit
Please attach a voided check, bank verification letter, or current Certificate of Insurance (PDF/PNG/JPEG, max 15 MB).

#v(28pt)
*Authorized Vendor Representative* \\
#v(48pt)
Signature & Certification Date
`;

  const fields: ContractTemplateFieldSpec[] = [
    {
      externalId: 'w9.tax_id',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.1, y: 0.3, w: 0.36, h: 0.038 },
      required: true,
      label: 'Taxpayer Identification Number (EIN / VAT)',
      fieldMeta: {
        typedField: {
          kind: 'tax_id',
        },
      },
    },
    {
      externalId: 'w9.ach_routing_number',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.1, y: 0.44, w: 0.36, h: 0.038 },
      required: true,
      label: 'ABA Bank Routing Number (9 digits)',
      fieldMeta: {
        typedField: {
          kind: 'bank_routing',
        },
      },
    },
    {
      externalId: 'w9.is_international_wire',
      recipientRole: 'counterparty',
      type: 'CHECKBOX',
      page: 1,
      bbox: { x: 0.54, y: 0.44, w: 0.04, h: 0.035 },
      required: false,
      label: 'Use International IBAN Wire',
    },
    ...(input.allowInternationalWire
      ? [
          {
            externalId: 'w9.iban',
            recipientRole: 'counterparty' as const,
            type: 'TEXT' as const,
            page: 1,
            bbox: { x: 0.54, y: 0.5, w: 0.36, h: 0.038 },
            required: false,
            label: 'International IBAN',
            fieldMeta: {
              typedField: {
                kind: 'iban',
              },
              visibilityCondition: {
                fieldExternalId: 'w9.is_international_wire',
                op: 'checked',
              },
              requiredCondition: {
                fieldExternalId: 'w9.is_international_wire',
                op: 'checked',
              },
            },
          },
        ]
      : []),
    {
      externalId: 'w9.bank_verification_exhibit',
      recipientRole: 'counterparty',
      type: 'FILE',
      page: 1,
      bbox: { x: 0.1, y: 0.6, w: 0.42, h: 0.045 },
      required: true,
      label: 'Voided Check / Bank Letter / COI',
      fieldMeta: {
        mergeAsExhibit: true,
        maxSizeBytes: 15 * 1024 * 1024,
      },
    },
    {
      externalId: 'w9.vendor_signature',
      recipientRole: 'counterparty',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.1, y: 0.74, w: 0.38, h: 0.07 },
      required: true,
      label: 'Authorized Vendor Signature',
    },
    {
      externalId: 'w9.signed_date',
      recipientRole: 'counterparty',
      type: 'DATE',
      page: 1,
      bbox: { x: 0.54, y: 0.76, w: 0.24, h: 0.035 },
      required: true,
      label: 'Certification Date',
    },
  ];

  return {
    templateId: 'w9-ach',
    templateVersion: '1.0',
    title: `W-9 & ACH Authorization - ${input.vendorLegalName}`,
    typstSource,
    fields,
    metadata: {
      templateId: 'w9-ach',
      templateVersion: '1.0',
      requesterLegalName: input.requesterLegalName,
      vendorLegalName: input.vendorLegalName,
      effectiveDate: input.effectiveDate,
      defaultCurrency: input.defaultCurrency,
    },
  };
};

const renderProposalTemplate = (rawInput: ProposalTemplateInput): RenderedContractTemplate => {
  const input = ZProposalTemplateInputSchema.parse(rawInput);

  const scopeBullets = input.scopeHighlights.map((item) => `- ${escapeTypstContent(item)}`).join('\n');

  const timelineSection =
    input.timeline.length > 0
      ? `== Implementation Timeline
#table(
  columns: (1.2fr, 2.5fr, 0.9fr),
  [*Phase*], [*Deliverable*], [*Target Date*],
${input.timeline
  .map(
    (step) =>
      `  [${escapeTypstContent(step.phase)}], [${escapeTypstContent(step.description)}], [${escapeTypstContent(step.targetDate)}],`,
  )
  .join('\n')}
)
`
      : '';

  const packageRows = input.packages
    .map(
      (pkg) =>
        `  [${escapeTypstContent(pkg.label)}], [${pkg.defaultQty}], [${escapeTypstContent(formatMinorUnitsDisplay(pkg.unitAmountMinor, input.currency))}], [${(pkg.taxRateBps / 100).toFixed(2)}\\%],`,
    )
    .join('\n');

  const typstSource = `${TYPST_BASE_HEADER}
= Commercial Proposal: ${escapeTypstContent(input.proposalTitle)}

*Proposal Number:* ${escapeTypstContent(input.proposalNumber)} \\
*Prepared For:* ${escapeTypstContent(input.prospect.legalName)} (${escapeTypstContent(input.prospect.address)}) \\
*Prepared By:* ${escapeTypstContent(input.provider.legalName)} \\
*Proposal Date:* ${escapeTypstContent(input.effectiveDate)} | *Valid Until:* ${escapeTypstContent(input.validUntilDate)}

== 1. Executive Summary
${escapeTypstContent(input.executiveSummary)}

== 2. Proposed Scope
${scopeBullets}

${timelineSection}
== 3. Interactive Pricing & Package Selection
Select optional packages and adjust quantities directly in the signing workspace. Subtotals, discounts, taxes, and grand totals are recomputed authoritatively on the server prior to cryptographic sealing.

#table(
  columns: (2.2fr, 0.7fr, 1.1fr, 0.8fr),
  [*Package / Add-On*], [*Default Qty*], [*Unit Price*], [*Tax*],
${packageRows}
)

*Billing Frequency:* ${escapeTypstContent(input.billingFrequency)} | *Discount:* ${input.discountPercent}\\%

== 4. Payment Schedule & Commercial Terms
*Payment Schedule:* ${escapeTypstContent(input.paymentScheduleSummary)} \\
*Legal Terms:* ${escapeTypstContent(input.legalTermsSummary)}

#v(24pt)
#grid(
  columns: (1fr, 1fr),
  gutter: 24pt,
  [*${escapeTypstContent(input.provider.legalName)}*\\ ${escapeTypstContent(input.provider.signerName)}\\ #v(48pt) Date:],
  [*${escapeTypstContent(input.prospect.legalName)}*\\ ${escapeTypstContent(input.prospect.signerName)}\\ #v(48pt) Date:],
)
`;

  const fields: ContractTemplateFieldSpec[] = [
    {
      externalId: 'proposal.valid_until_date',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.62, y: 0.16, w: 0.24, h: 0.035 },
      required: true,
      label: 'Proposal Expiration Date',
      fieldMeta: {
        typedField: {
          kind: 'iso_date',
        },
        readOnly: true,
        text: input.validUntilDate,
      },
    },
    {
      externalId: 'proposal.packages',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.08, y: 0.4, w: 0.84, h: 0.18 },
      required: true,
      label: 'Selectable Packages & Add-Ons',
      fieldMeta: {
        lineItemTable: {
          currency: input.currency,
          rows: input.packages.map((item) => ({
            itemKey: item.itemKey,
            label: item.label,
            unitAmountMinor: item.unitAmountMinor,
            currency: input.currency,
            selectable: item.selectable,
            selectedDefault: item.selectedDefault,
            quantityEditable: item.quantityEditable,
            defaultQty: item.defaultQty,
            minQty: item.minQty,
            maxQty: item.maxQty,
            taxRateBps: item.taxRateBps,
          })),
        },
      },
    },
    {
      externalId: 'proposal.discount_percent',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.08, y: 0.6, w: 0.2, h: 0.035 },
      required: true,
      label: 'Discount Percentage',
      fieldMeta: {
        typedField: {
          kind: 'percentage',
        },
        readOnly: true,
        text: String(input.discountPercent),
      },
    },
    {
      externalId: 'proposal.billing_contact_email',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.3, y: 0.6, w: 0.26, h: 0.035 },
      required: true,
      label: 'Billing Contact Email',
    },
    {
      externalId: 'proposal.purchase_order_number',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.58, y: 0.6, w: 0.16, h: 0.035 },
      required: false,
      label: 'PO Number (Optional)',
    },
    {
      externalId: 'proposal.net_total_minor',
      recipientRole: 'counterparty',
      type: 'TEXT',
      page: 1,
      bbox: { x: 0.76, y: 0.6, w: 0.16, h: 0.035 },
      required: true,
      label: 'Computed Proposal Net Total',
      fieldMeta: {
        formula: {
          expression: 'round(proposal_packages * (1 - proposal_discount_percent / 100))',
          currency: input.currency,
        },
        readOnly: true,
      },
    },
    {
      externalId: 'proposal.provider_signature',
      recipientRole: 'provider',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.1, y: 0.74, w: 0.34, h: 0.07 },
      required: true,
      label: 'Provider Signature',
    },
    {
      externalId: 'proposal.provider_signed_date',
      recipientRole: 'provider',
      type: 'DATE',
      page: 1,
      bbox: { x: 0.1, y: 0.83, w: 0.24, h: 0.035 },
      required: true,
      label: 'Provider Signed Date',
    },
    {
      externalId: 'proposal.prospect_signature',
      recipientRole: 'counterparty',
      type: 'SIGNATURE',
      page: 1,
      bbox: { x: 0.54, y: 0.74, w: 0.34, h: 0.07 },
      required: true,
      label: 'Customer Acceptance Signature',
    },
    {
      externalId: 'proposal.prospect_signed_date',
      recipientRole: 'counterparty',
      type: 'DATE',
      page: 1,
      bbox: { x: 0.54, y: 0.83, w: 0.24, h: 0.035 },
      required: true,
      label: 'Customer Acceptance Date',
    },
  ];

  return {
    templateId: 'proposal',
    templateVersion: '1.0',
    title: `Proposal ${input.proposalNumber} - ${input.prospect.legalName}`,
    typstSource,
    fields,
    metadata: {
      templateId: 'proposal',
      templateVersion: '1.0',
      proposalNumber: input.proposalNumber,
      proposalTitle: input.proposalTitle,
      effectiveDate: input.effectiveDate,
      validUntilDate: input.validUntilDate,
      currency: input.currency,
      billingFrequency: input.billingFrequency,
      discountPercent: input.discountPercent,
    },
  };
};

type ZW9AchTemplateInput = W9AchTemplateInput;

export const CONTRACT_TEMPLATE_IDS: readonly ContractTemplateId[] = [
  'msa',
  'nda',
  'sow',
  'order-form',
  'w9-ach',
  'proposal',
];

export const renderContractTemplate = <T extends ContractTemplateId>(
  templateId: T,
  input: ContractTemplateInputMap[T],
): RenderedContractTemplate => {
  switch (templateId) {
    case 'msa':
      return renderMsaTemplate(input as MsaTemplateInput);
    case 'nda':
      return renderNdaTemplate(input as NdaTemplateInput);
    case 'sow':
      return renderSowTemplate(input as SowTemplateInput);
    case 'order-form':
      return renderOrderFormTemplate(input as OrderFormTemplateInput);
    case 'w9-ach':
      return renderW9AchTemplate(input as W9AchTemplateInput);
    case 'proposal':
      return renderProposalTemplate(input as ProposalTemplateInput);
    default:
      throw new Error(`Unknown contract template ID: ${String(templateId)}`);
  }
};
