import { WebhookVerificationError } from '../errors.js';
import { verifyWebhook } from '../verify.js';
import {
  DEFAULT_LIMIT,
  errorStatus,
  providerName,
  readWebBody,
  type MiddlewareOptions,
  type ProviderArg,
} from './shared.js';

export interface VerifiedRequest {
  rawBody: Buffer;
  text: string;
  json<T = unknown>(): T;
}

/**
 * Verifies a Web `Request` (Next.js route handlers, Hono, Bun, Deno, Remix) and returns its body.
 * Throws a {@link WebhookVerificationError} when invalid. The request body is consumed.
 *
 * @example
 * export async function POST(req: Request) {
 *   const { json } = await verifyRequest('github', req, { secret });
 *   const event = json();
 * }
 */
export const verifyRequest = async (
  provider: ProviderArg,
  request: Request,
  options: MiddlewareOptions & { url?: string },
): Promise<VerifiedRequest> => {
  const { limit = DEFAULT_LIMIT, url, ...verifyOptions } = options;
  const rawBody = await readWebBody(request, limit, providerName(provider));
  verifyWebhook(provider, {
    ...verifyOptions,
    payload: rawBody,
    headers: request.headers,
    url: url ?? request.url,
  });
  const text = rawBody.toString('utf8');
  return { rawBody, text, json: <T>() => JSON.parse(text) as T };
};

/**
 * Wraps a route handler so it only runs for verified requests; others get a 400 JSON response.
 *
 * @example
 * export const POST = withWebhook('stripe', { secret }, async (event) => Response.json({ ok: true }));
 */
export const withWebhook =
  (
    provider: ProviderArg,
    options: MiddlewareOptions & { url?: string },
    handler: (
      verified: VerifiedRequest,
      request: Request,
    ) => Response | Promise<Response>,
  ) =>
  async (request: Request): Promise<Response> => {
    let verified: VerifiedRequest;
    try {
      verified = await verifyRequest(provider, request, options);
    } catch (err) {
      if (!(err instanceof WebhookVerificationError)) throw err;
      return Response.json({ error: err.code }, { status: errorStatus(err) });
    }
    return handler(verified, request);
  };

export type { MiddlewareOptions, ProviderArg } from './shared.js';
