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
    const { token, destinationRef } = input;

    return await requestRecipientSmsOtp({
      token,
      destinationRef,
      requestMetadata: ctx.metadata.requestMetadata,
    });
  });
