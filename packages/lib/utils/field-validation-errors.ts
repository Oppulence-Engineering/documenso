import { z } from 'zod';

export const FIELD_VALIDATION_FAILED_CODE = 'FIELD_VALIDATION_FAILED';
export const FIELD_VALIDATION_UNAVAILABLE_CODE = 'FIELD_VALIDATION_UNAVAILABLE';

export const ZFieldValidationErrorItemSchema = z.object({
  fieldId: z.string().optional(),
  externalId: z.string().optional(),
  message: z.string().min(1).max(500),
});

export type FieldValidationErrorItem = z.infer<typeof ZFieldValidationErrorItemSchema>;

export const formatFieldValidationUserMessage = (fieldErrors: readonly FieldValidationErrorItem[]): string => {
  return JSON.stringify({ fieldErrors });
};

export const parseFieldValidationUserMessage = (raw?: string | null): FieldValidationErrorItem[] => {
  if (!raw) {
    return [];
  }

  try {
    const parsed = z
      .object({
        fieldErrors: z.array(ZFieldValidationErrorItemSchema),
      })
      .safeParse(JSON.parse(raw));

    return parsed.success ? parsed.data.fieldErrors : [];
  } catch {
    return [];
  }
};
