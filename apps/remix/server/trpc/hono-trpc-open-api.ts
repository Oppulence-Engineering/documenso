import { API_V2_BETA_URL, API_V2_URL, formatPath } from '@documenso/lib/constants/app';
import { AppError, genericErrorCodeToTrpcErrorCodeMap } from '@documenso/lib/errors/app-error';
import { createTrpcContext } from '@documenso/trpc/server/context';
import { appRouter } from '@documenso/trpc/server/router';
import { createOpenApiFetchHandler } from '@documenso/trpc/utils/openapi-fetch-handler';
import { handleTrpcRouterError } from '@documenso/trpc/utils/trpc-error-handler';
import type { Context } from 'hono';

type OpenApiTrpcServerHandlerOptions = {
  isBeta: boolean;
};

export const openApiTrpcServerHandler = async (c: Context, { isBeta }: OpenApiTrpcServerHandlerOptions) => {
  const endpoint = formatPath(isBeta ? API_V2_BETA_URL : API_V2_URL) as `/${string}`;

  return createOpenApiFetchHandler<typeof appRouter>({
    endpoint,
    router: appRouter,
    createContext: async () => createTrpcContext({ c, requestSource: 'apiV2' }),
    req: c.req.raw,
    onError: (opts) => handleTrpcRouterError(opts, 'apiV2'),
    // Not sure why we need to do this since we handle it in errorFormatter which runs after this.
    responseMeta: (opts) => {
      if (opts.errors[0]?.cause instanceof AppError) {
        const appError = AppError.parseError(opts.errors[0].cause);

        // CSC_REQUEST_FAILED stores the upstream TSP status in `statusCode` while intentionally
        // returning 500 to callers; all other AppErrors honor explicit `statusCode` (e.g. 422, 413, 409, 503).
        const httpStatus =
          appError.code === 'CSC_REQUEST_FAILED'
            ? (genericErrorCodeToTrpcErrorCodeMap[appError.code]?.status ?? 500)
            : (appError.statusCode ?? genericErrorCodeToTrpcErrorCodeMap[appError.code]?.status ?? 400);

        return {
          status: httpStatus,
        };
      }

      if (opts.errors.length === 0 && opts.paths?.includes('envelope.batch.use')) {
        return {
          status: 202,
        };
      }

      return {};
    },
  });
};
