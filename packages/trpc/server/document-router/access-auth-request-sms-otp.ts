import { assertRecipientTokenAccessPolicy } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { requestRecipientSmsOtp } from '@documenso/lib/server-only/sms-otp/sms-otp';

import { procedure } from '../trpc';
import {
  ZAccessAuthRequestSmsOtpRequestSchema,
  ZAccessAuthRequestSmsOtpResponseSchema,
} from './access-auth-request-sms-otp.types';

export const accessAuthRequestSmsOtpRoute = procedure
  .input(ZAccessAuthRequestSmsOtpRequestSchema)
  .output(ZAccessAuthRequestSmsOtpResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { token } = input;

    await assertRecipientTokenAccessPolicy({
      token,
      getHeader: (headerName) => ctx.req.headers.get(headerName),
      socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
    });

    return await requestRecipientSmsOtp({
      token,
      requestMetadata: ctx.metadata.requestMetadata,
    });
  });
