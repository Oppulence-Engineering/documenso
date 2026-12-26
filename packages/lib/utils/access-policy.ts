import { isIP } from 'node:net';
import { z } from 'zod';

const ISO_COUNTRY_RE = /^[A-Z]{2}$/;

const BIGINT_ZERO = BigInt(0);
const BIGINT_8 = BigInt(8);
const BIGINT_16 = BigInt(16);
const BIGINT_32 = BigInt(32);
const BIGINT_FFFF = BigInt(0xffff);
const BIGINT_FFFFFFFF = BigInt(0xffffffff);
const BIGINT_V4_MAPPED_PREFIX = BigInt('0xffff00000000');

const parseIpv4ToBigInt = (ip: string): bigint | null => {
  const octets = ip.split('.');

  if (octets.length !== 4) {
    return null;
  }

  let acc = BIGINT_ZERO;

  for (const part of octets) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }

    const num = Number.parseInt(part, 10);

    if (num < 0 || num > 255) {
      return null;
    }

    acc = (acc << BIGINT_8) | BigInt(num);
  }

  return acc;
};

const parseIpv6ToBigInt = (ip: string): bigint | null => {
  const lower = ip.toLowerCase();

  // Strip optional zone id (e.g. %eth0)
  const clean = lower.split('%')[0];
  const doubleColonParts = clean.split('::');

  if (doubleColonParts.length > 2) {
    return null;
  }

  const expandSegment = (segment: string): string[] | null => {
    if (!segment) {
      return [];
    }

    const parts = segment.split(':');
    const out: string[] = [];

    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];

      if (part.includes('.')) {
        if (i !== parts.length - 1) {
          return null;
        }

        const v4 = parseIpv4ToBigInt(part);

        if (v4 === null) {
          return null;
        }

        out.push(((v4 >> BIGINT_16) & BIGINT_FFFF).toString(16));
        out.push((v4 & BIGINT_FFFF).toString(16));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(part)) {
          return null;
        }

        out.push(part);
      }
    }

    return out;
  };

  const left = expandSegment(doubleColonParts[0]);
  const right = doubleColonParts.length === 2 ? expandSegment(doubleColonParts[1]) : [];

  if (!left || !right) {
    return null;
  }

  let groups: string[];

  if (doubleColonParts.length === 2) {
    const missing = 8 - (left.length + right.length);

    if (missing < 1) {
      return null;
    }

    groups = [...left, ...Array.from({ length: missing }, () => '0'), ...right];
  } else {
    if (left.length !== 8) {
      return null;
    }

    groups = left;
  }

  let acc = BIGINT_ZERO;

  for (const g of groups) {
    acc = (acc << BIGINT_16) | BigInt(Number.parseInt(g, 16));
  }

  return acc;
};

export type ParsedIp = {
  family: 4 | 6;
  value: bigint;
};

/**
 * Parses IPv4 or IPv6 addresses, normalizing IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
 * to IPv4 so IPv4 CIDR rules cannot be bypassed via IPv6-mapped sockets.
 */
export const parseIpAddress = (rawIp: string): ParsedIp | null => {
  const trimmed = rawIp.trim().replace(/^\[|\]$/g, '');

  if (!trimmed) {
    return null;
  }

  const version = isIP(trimmed);

  if (version === 4) {
    const value = parseIpv4ToBigInt(trimmed);
    return value === null ? null : { family: 4, value };
  }

  if (version === 6) {
    const value = parseIpv6ToBigInt(trimmed);

    if (value === null) {
      return null;
    }

    // Normalize ::ffff:0:0/96 (IPv4-mapped IPv6) to IPv4
    if (value >> BIGINT_32 === BIGINT_V4_MAPPED_PREFIX >> BIGINT_32) {
      return { family: 4, value: value & BIGINT_FFFFFFFF };
    }

    return { family: 6, value };
  }

  return null;
};

export const isValidCidr = (cidr: string): boolean => {
  const trimmed = cidr.trim();
  const slashIndex = trimmed.indexOf('/');

  if (slashIndex === -1) {
    return parseIpAddress(trimmed) !== null;
  }

  const ipPart = trimmed.slice(0, slashIndex);
  const prefixPart = trimmed.slice(slashIndex + 1);

  if (!/^\d{1,3}$/.test(prefixPart)) {
    return false;
  }

  const parsed = parseIpAddress(ipPart);

  if (!parsed) {
    return false;
  }

  const prefix = Number.parseInt(prefixPart, 10);
  const maxPrefix = parsed.family === 4 ? 32 : 128;

  return prefix >= 0 && prefix <= maxPrefix;
};

export const ipMatchesCidr = (rawIp: string, cidr: string): boolean => {
  const ip = parseIpAddress(rawIp);

  if (!ip) {
    return false;
  }

  const trimmed = cidr.trim();
  const slashIndex = trimmed.indexOf('/');
  const networkIp = parseIpAddress(slashIndex === -1 ? trimmed : trimmed.slice(0, slashIndex));

  if (!networkIp || networkIp.family !== ip.family) {
    return false;
  }

  const maxBits = ip.family === 4 ? 32 : 128;
  const prefix = slashIndex === -1 ? maxBits : Number.parseInt(trimmed.slice(slashIndex + 1), 10);

  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxBits) {
    return false;
  }

  if (prefix === 0) {
    return true;
  }

  const shift = BigInt(maxBits - prefix);
  return ip.value >> shift === networkIp.value >> shift;
};

export const ZAccessPolicySchema = z.object({
  allowedCidrs: z
    .array(z.string().refine(isValidCidr, { message: 'Invalid CIDR range' }))
    .max(100)
    .optional(),
  deniedCidrs: z
    .array(z.string().refine(isValidCidr, { message: 'Invalid CIDR range' }))
    .max(100)
    .optional(),
  allowedCountries: z
    .array(z.string().trim().toUpperCase().regex(ISO_COUNTRY_RE, 'Must be a 2-letter ISO-3166 alpha-2 country code'))
    .max(250)
    .optional(),
  deniedCountries: z
    .array(z.string().trim().toUpperCase().regex(ISO_COUNTRY_RE, 'Must be a 2-letter ISO-3166 alpha-2 country code'))
    .max(250)
    .optional(),
});

export type TAccessPolicy = z.infer<typeof ZAccessPolicySchema>;

export type AccessPolicyEvaluationResult =
  | { allowed: true }
  | { allowed: false; reason: 'DENIED_CIDR' | 'NOT_IN_ALLOWED_CIDR' | 'DENIED_COUNTRY' | 'NOT_IN_ALLOWED_COUNTRY' };

/**
 * Evaluates a CIDR + ISO-3166 country policy fail-closed:
 * - Explicit deny rules always win over allow rules.
 * - Non-empty allowlists fail closed whenever client IP/country is missing or unmatched.
 */
export const evaluateAccessPolicy = ({
  policy,
  ipAddress,
  countryCode,
}: {
  policy: TAccessPolicy | null | undefined;
  ipAddress: string | null | undefined;
  countryCode: string | null | undefined;
}): AccessPolicyEvaluationResult => {
  if (!policy) {
    return { allowed: true };
  }

  const normalizedIp = ipAddress?.trim() || null;
  const normalizedCountry = countryCode?.trim().toUpperCase() || null;

  if (policy.deniedCidrs && policy.deniedCidrs.length > 0 && normalizedIp) {
    if (policy.deniedCidrs.some((cidr) => ipMatchesCidr(normalizedIp, cidr))) {
      return { allowed: false, reason: 'DENIED_CIDR' };
    }
  }

  if (policy.deniedCountries && policy.deniedCountries.length > 0 && normalizedCountry) {
    if (policy.deniedCountries.includes(normalizedCountry)) {
      return { allowed: false, reason: 'DENIED_COUNTRY' };
    }
  }

  if (policy.allowedCidrs && policy.allowedCidrs.length > 0) {
    if (!normalizedIp || !policy.allowedCidrs.some((cidr) => ipMatchesCidr(normalizedIp, cidr))) {
      return { allowed: false, reason: 'NOT_IN_ALLOWED_CIDR' };
    }
  }

  if (policy.allowedCountries && policy.allowedCountries.length > 0) {
    if (
      !normalizedCountry ||
      !ISO_COUNTRY_RE.test(normalizedCountry) ||
      !policy.allowedCountries.includes(normalizedCountry)
    ) {
      return { allowed: false, reason: 'NOT_IN_ALLOWED_COUNTRY' };
    }
  }

  return { allowed: true };
};

/**
 * Extracts client IP and ISO-3166 country code from trusted proxy headers.
 * Prevents X-Forwarded-For spoofing by only honoring proxy headers when explicitly
 * trusted and selecting the right-most untrusted hop.
 */
export const extractTrustedClientNetworkContext = ({
  getHeader,
  remoteAddress,
  trustedProxyCidrs = [],
  trustProxyHeaders = false,
}: {
  getHeader: (name: string) => string | null | undefined;
  remoteAddress?: string | null;
  trustedProxyCidrs?: readonly string[];
  trustProxyHeaders?: boolean;
}): { ipAddress: string | null; countryCode: string | null } => {
  const remote = remoteAddress?.trim() || null;
  const isFromTrustedProxy =
    trustProxyHeaders || (Boolean(remote) && trustedProxyCidrs.some((cidr) => ipMatchesCidr(remote!, cidr)));

  if (!isFromTrustedProxy) {
    return {
      ipAddress: remote,
      countryCode: null,
    };
  }

  const xff = getHeader('x-forwarded-for');
  let resolvedIp = remote;

  if (xff) {
    const hops = xff
      .split(',')
      .map((part) => part.trim())
      .filter((part) => parseIpAddress(part) !== null);

    if (hops.length > 0) {
      if (trustedProxyCidrs.length > 0) {
        // Walk right-to-left skipping known proxy hops so spoofed left-most values cannot bypass CIDR rules.
        let candidate = hops[0];

        for (let i = hops.length - 1; i >= 0; i -= 1) {
          if (!trustedProxyCidrs.some((cidr) => ipMatchesCidr(hops[i], cidr))) {
            candidate = hops[i];
            break;
          }
        }

        resolvedIp = candidate;
      } else {
        resolvedIp = hops[hops.length - 1];
      }
    }
  } else {
    const cfConnectingIp = getHeader('cf-connecting-ip')?.trim();

    if (cfConnectingIp && parseIpAddress(cfConnectingIp)) {
      resolvedIp = cfConnectingIp;
    }
  }

  const rawCountry = getHeader('cf-ipcountry')?.trim().toUpperCase() || null;
  const countryCode =
    rawCountry && ISO_COUNTRY_RE.test(rawCountry) && rawCountry !== 'XX' && rawCountry !== 'T1' ? rawCountry : null;

  return {
    ipAddress: resolvedIp,
    countryCode,
  };
};
