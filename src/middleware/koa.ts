import type { IncomingMessage } from 'node:http';

import { WebhookVerificationError } from '../errors.js';
import { verifyWebhook } from '../verify.js';
import {
  DEFAULT_LIMIT,
  errorStatus,
  notRaw,
  parseBody,
  providerName,
  rawFrom,
  readStream,
  type MiddlewareOptions,
  type ProviderArg,
} from './shared.js';

export interface Context {
  req: IncomingMessage;
  href: string;
  status: number;
  body: unknown;
  state: Record<string, unknown>;
  request: { body?: unknown; rawBody?: unknown };
}

export interface KoaWebhookOptions extends MiddlewareOptions {
  /** Request url for Twilio and Square. Defaults to `ctx.href`. */
  url?: (ctx: Context) => string;
  onError?: (err: WebhookVerificationError, ctx: Context) => void;
}

/**
 * Koa middleware. Works with or without koa-bodyparser (it reads `ctx.request.rawBody`).
 * On success `ctx.request.body` is the parsed body and `ctx.state.webhook.rawBody` the raw bytes.
 *
 * @example
 * router.post('/webhooks/github', koaWebhook('github', { secret }), handler);
 */
export const koaWebhook = (provider: ProviderArg, options: KoaWebhookOptions) => {
  const name = providerName(provider);
  const {
    limit = DEFAULT_LIMIT,
    url = (ctx: Context) => ctx.href,
    onError,
    ...verifyOptions
  } = options;

  return async (ctx: Context, next: () => Promise<unknown>) => {
    try {
      let raw = rawFrom(ctx.request.rawBody) ?? rawFrom(ctx.request.body);
      if (raw === undefined) {
        if (ctx.request.body !== undefined || ctx.req.readableEnded)
          throw notRaw(name);
        raw = await readStream(ctx.req, limit, name);
        ctx.request.body = parseBody(raw, ctx.req.headers['content-type']);
      }
      verifyWebhook(provider, {
        ...verifyOptions,
        payload: raw,
        headers: ctx.req.headers,
        url: url(ctx),
      });
      ctx.state.webhook = { provider: name, rawBody: raw };
    } catch (err) {
      if (!(err instanceof WebhookVerificationError)) throw err;
      if (onError) return onError(err, ctx);
      ctx.status = errorStatus(err);
      ctx.body = { error: err.code };
      return;
    }
    await next();
  };
};

export type { MiddlewareOptions, ProviderArg } from './shared.js';
