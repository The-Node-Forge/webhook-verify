import type { IncomingMessage, ServerResponse } from 'node:http';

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

export type Request = IncomingMessage & {
  body?: unknown;
  rawBody?: unknown;
  originalUrl?: string;
  protocol?: string;
  webhook?: { provider: string; rawBody: Buffer };
};
export type Next = (err?: unknown) => void;

export interface ExpressWebhookOptions extends MiddlewareOptions {
  /** Request url for Twilio and Square. Defaults to protocol + host + original url. */
  url?: (req: Request) => string;
  /** Handles verification failures. Defaults to a 400 JSON response. */
  onError?: (
    err: WebhookVerificationError,
    req: Request,
    res: ServerResponse,
    next: Next,
  ) => void;
}

const defaultUrl = (req: Request) => {
  const protocol =
    req.protocol ??
    ((req.socket as { encrypted?: boolean }).encrypted ? 'https' : 'http');
  return `${protocol}://${req.headers.host}${req.originalUrl ?? req.url}`;
};

/**
 * Express / Connect middleware. Mount it on the webhook route before `express.json()`,
 * or after `express.raw()`. On success `req.body` is the parsed JSON (or text) and
 * `req.webhook.rawBody` the raw bytes.
 *
 * @example
 * app.post('/webhooks/stripe', expressWebhook('stripe', { secret }), (req, res) => {...});
 */
export const expressWebhook = (
  provider: ProviderArg,
  options: ExpressWebhookOptions,
) => {
  const name = providerName(provider);
  const {
    limit = DEFAULT_LIMIT,
    url = defaultUrl,
    onError,
    ...verifyOptions
  } = options;

  return async (req: Request, res: ServerResponse, next: Next) => {
    try {
      let raw = rawFrom(req.body) ?? rawFrom(req.rawBody);
      const fromStream = raw === undefined;
      if (fromStream) {
        if (req.body !== undefined || req.readableEnded) throw notRaw(name);
        raw = await readStream(req, limit, name);
      }
      verifyWebhook(provider, {
        ...verifyOptions,
        payload: raw as Buffer,
        headers: req.headers,
        url: url(req),
      });
      req.webhook = { provider: name, rawBody: raw as Buffer };
      if (fromStream || Buffer.isBuffer(req.body)) {
        req.body = parseBody(raw as Buffer, req.headers['content-type']);
      }
      next();
    } catch (err) {
      if (!(err instanceof WebhookVerificationError)) return next(err);
      if (onError) return onError(err, req, res, next);
      res.statusCode = errorStatus(err);
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: err.code }));
    }
  };
};

export type { MiddlewareOptions, ProviderArg } from './shared.js';
