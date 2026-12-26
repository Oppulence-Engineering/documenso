/**
 * Escapes untrusted text for safe interpolation into Typst content blocks (`[...]`)
 * and Typst string literals (`"..."`).
 *
 * Prevents Typst code injection (`#eval`, `#import`, `#include`, `#plugin`, `#std`,
 * `@preview/`, `..` path traversal, markup escapes, and newline breakouts).
 */
export const escapeTypstContent = (value: string): string => {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/([#*_$@<>`[\]{}()~])/g, '\\$1')
    .replace(/\r\n?/g, '\n');
};

export const escapeTypstString = (value: string): string => {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\r/g, '\\r').replace(/\n/g, '\\n');
};

export const formatMinorUnitsDisplay = (amountMinor: number, currency: string): string => {
  const safeCurrency = /^[A-Z]{3}$/.test(currency) ? currency : 'USD';
  const zeroDecimal = new Set(['BIF', 'CLP', 'DJF', 'GNF', 'JPY', 'KMF', 'KRW', 'MGA', 'PYG', 'RWF', 'UGX', 'VND']);
  const sign = amountMinor < 0 ? '-' : '';
  const abs = Math.abs(Math.trunc(amountMinor));

  if (zeroDecimal.has(safeCurrency)) {
    return `${sign}${safeCurrency} ${abs.toLocaleString('en-US')}`;
  }

  const whole = Math.floor(abs / 100);
  const cents = String(abs % 100).padStart(2, '0');

  return `${sign}${safeCurrency} ${whole.toLocaleString('en-US')}.${cents}`;
};
