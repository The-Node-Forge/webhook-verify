import { WebhookVerificationError } from '../errors.js';
import { verifyWebhook } from '../verify.js';
import {
  errorStatus,
  parseBody,
  providerName,
  type MiddlewareOptions,
  type ProviderArg,
} from './shared.js';

export interface FastifyRequest {
  headers: Record<string, string | string[] | undefined>;
  protocol: string;
  hostname: string;
  url: string;
  rawBody?: Buffer;
  webhook?: { provider: string; rawBody: Buffer };
}
export interface FastifyReply {
  code(status: number): FastifyReply;
  send(payload: unknown): FastifyReply;
}
type ParserDone = (err: Error | null, body?: unknown) => void;
export interface FastifyInstance {
  removeContentTypeParser(type: string | string[]): void;
  addContentTypeParser(
    type: string,
    options: { parseAs: 'buffer'; bodyLimit?: number },
    parser: (req: FastifyRequest, body: Buffer, done: ParserDone) => void,
  ): void;
  addHook(
    name: 'preHandler',
    hook: (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>,
  ): void;
}

export interface FastifyWebhookOptions extends MiddlewareOptions {
  /** Request url for Twilio and Square. Defaults to protocol + host + url. */
  url?: (req: FastifyRequest) => string;
  onError?: (
    err: WebhookVerificationError,
    req: FastifyRequest,
    reply: FastifyReply,
  ) => unknown;
}

/**
 * Fastify plugin. Register it inside the scope that holds your webhook routes; it keeps the
 * raw body, then verifies it before the handler runs. `request.body` is still parsed.
 *
 * @example
 * app.register(async (scope) => {
 *   await scope.register(fastifyWebhook('stripe', { secret }));
 *   scope.post('/webhooks/stripe', handler);
 * });
 */
export const fastifyWebhook = (
  provider: ProviderArg,
  options: FastifyWebhookOptions,
) => {
  const name = providerName(provider);
  const {
    limit,
    url = (req: FastifyRequest) => `${req.protocol}://${req.hostname}${req.url}`,
    onError,
    ...verifyOptions
  } = options;

  const plugin = async (fastify: FastifyInstance) => {
    fastify.removeContentTypeParser(['application/json', 'text/plain']);
    fastify.addContentTypeParser(
      '*',
      { parseAs: 'buffer', bodyLimit: limit },
      (req, body, done) => {
        req.rawBody = body;
        done(
          null,
          parseBody(body, req.headers['content-type'] as string | undefined),
        );
      },
    );
    fastify.addHook('preHandler', async (req, reply) => {
      try {
        verifyWebhook(provider, {
          ...verifyOptions,
          payload: req.rawBody ?? Buffer.alloc(0),
          headers: req.headers,
          url: url(req),
        });
        req.webhook = { provider: name, rawBody: req.rawBody ?? Buffer.alloc(0) };
      } catch (err) {
        if (!(err instanceof WebhookVerificationError)) throw err;
        if (onError) return onError(err, req, reply);
        return reply.code(errorStatus(err)).send({ error: err.code });
      }
    });
  };
  // same as fastify-plugin: hooks apply to the scope this is registered in
  (plugin as unknown as Record<symbol, boolean>)[Symbol.for('skip-override')] = true;
  return plugin;
};

export type { MiddlewareOptions, ProviderArg } from './shared.js';
