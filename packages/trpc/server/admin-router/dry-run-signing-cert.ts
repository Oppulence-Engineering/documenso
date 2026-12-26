import { dryRunSigningCertificate } from '@documenso/lib/server-only/cert/dry-run-staged-signing';

import { adminProcedure } from '../trpc';
import {
  dryRunSigningCertMeta,
  ZDryRunSigningCertRequestSchema,
  ZDryRunSigningCertResponseSchema,
} from './dry-run-signing-cert.types';

export const dryRunSigningCertRoute = adminProcedure
  .meta(dryRunSigningCertMeta)
  .input(ZDryRunSigningCertRequestSchema)
  .output(ZDryRunSigningCertResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { slot } = input;

    ctx.logger.info({
      input: {
        slot,
      },
    });

    return await dryRunSigningCertificate({ slot });
  });
