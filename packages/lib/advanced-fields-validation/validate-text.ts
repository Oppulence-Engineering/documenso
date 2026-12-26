import type { TTextFieldMeta as TextFieldMeta } from '../types/field-meta';
import { validateTypedFieldFormatDefinition, validateTypedFieldValue } from '../universal/typed-fields';

export const validateTextField = (
  value: string,
  fieldMeta: TextFieldMeta,
  isSigningPage: boolean = false,
): string[] => {
  const errors = [];

  const { characterLimit, readOnly, required, fontSize, typedFormat } = fieldMeta;

  if (required && value.trim().length === 0 && isSigningPage) {
    errors.push('Value is required');
  }

  if (characterLimit !== undefined && characterLimit > 0 && value.length > characterLimit) {
    errors.push(`Value length (${value.length}) exceeds the character limit (${characterLimit})`);
  }

  if (readOnly && value.trim().length === 0) {
    errors.push('A read-only field must have text');
  }

  if (readOnly && required) {
    errors.push('A field cannot be both read-only and required');
  }

  if (fontSize && (fontSize < 8 || fontSize > 96)) {
    errors.push('Font size must be between 8 and 96.');
  }

  if (typedFormat) {
    const defErrors = validateTypedFieldFormatDefinition(typedFormat);
    errors.push(...defErrors);

    if (defErrors.length === 0 && value.length > 0 && value.trim().length === 0) {
      errors.push('Value cannot be whitespace only');
    } else if (defErrors.length === 0 && value.trim().length > 0) {
      const typedResult = validateTypedFieldValue(value, typedFormat);

      if (!typedResult.valid) {
        errors.push(...typedResult.errors);
      }
    }
  }

  return errors;
};
