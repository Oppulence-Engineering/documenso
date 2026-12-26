import type { SigningCertificateStatus } from './cert-status';

const escapePrometheusLabel = (value: string): string => {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
};

/**
 * Formats signing certificate health as Prometheus text exposition format.
 */
export const formatSigningCertPrometheusMetrics = (status: SigningCertificateStatus): string => {
  const labels = [
    `provider="${escapePrometheusLabel(status.provider)}"`,
    `slot="${escapePrometheusLabel(status.slot)}"`,
    `status="${escapePrometheusLabel(status.status)}"`,
    `thumbprint="${escapePrometheusLabel(status.thumbprintSha256 ?? 'none')}"`,
  ].join(',');

  const daysRemaining = status.daysToExpiry ?? -1;
  const available = status.isAvailable ? 1 : 0;

  return [
    '# HELP documenso_signing_cert_days_remaining Days remaining until the active signing certificate expires.',
    '# TYPE documenso_signing_cert_days_remaining gauge',
    `documenso_signing_cert_days_remaining{${labels}} ${daysRemaining}`,
    '# HELP documenso_signing_cert_available Whether the signing certificate is currently valid and available (1=yes, 0=no).',
    '# TYPE documenso_signing_cert_available gauge',
    `documenso_signing_cert_available{${labels}} ${available}`,
    '',
  ].join('\n');
};
