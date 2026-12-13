import { WebhookVerificationError } from './errors.js';
import { readHeader } from './headers.js';
import { discord } from './providers/discord.js';
import { paddle, stripe } from './providers/stripe.js';
import {
  github,
  linear,
  shopify,
  slack,
  square,
  twitch,
  typeform,
  zoom,
} from './providers/simple.js';
import {
  createStandardWebhooksProvider,
  gitlab,
  standardWebhooks,
} from './providers/standard.js';
import { twilio } from './providers/twilio.js';
import type {
  Provider,
  SignOptions,
  VerifyContext,
  VerifyOptions,
} from './types.js';

export const providers = {
  stripe,
  github,
  slack,
  shopify,
  twilio,
  discord,
  linear,
  paddle,
  square,
  twitch,
  zoom,
  typeform,
  gitlab,
  'standard-webhooks': standardWebhooks,
  svix: createStandardWebhooksProvider('svix'),
  clerk: createStandardWebhooksProvider('clerk'),
  resend: createStandardWebhooksProvider('resend'),
} satisfies Record<string, Provider>;

export type ProviderName = keyof typeof providers;

const resolve = (provider: ProviderName | Provider): Provider => {
  if (typeof provider === 'object') return provider;
  const found = (providers as Record<string, Provider>)[provider];
  if (!found || !Object.hasOwn(providers, provider)) {
    throw new WebhookVerificationError(
      'unknown_provider',
      String(provider),
      `unknown provider, expected one of ${Object.keys(providers).join(', ')}`,
    );
  }
  return found;
};

/**
 * Verifies a webhook signature and throws a {@link WebhookVerificationError} if it is invalid.
 *
 * @example
 * verifyWebhook('stripe', { payload: rawBody, headers: req.headers, secret });
 */
export const verifyWebhook = (
  provider: ProviderName | Provider,
  options: VerifyOptions,
): void => {
  const p = resolve(provider);
  const fail = (code: WebhookVerificationError['code'], message: string): never => {
    throw new WebhookVerificationError(code, p.name, message);
  };

  const { payload } = options;
  if (typeof payload !== 'string' && !(payload instanceof Uint8Array)) {
    fail(
      'invalid_payload',
      'payload must be the raw body as a string or Buffer; a parsed object cannot be verified',
    );
  }
  const secrets = (
    Array.isArray(options.secret) ? options.secret : [options.secret]
  ).filter((s): s is string => typeof s === 'string' && s.length > 0);
  if (secrets.length === 0) fail('missing_secret', 'a secret is required');

  const now = options.now ?? Math.floor(Date.now() / 1000);
  const ctx: VerifyContext = {
    body:
      typeof payload === 'string'
        ? Buffer.from(payload, 'utf8')
        : Buffer.from(payload),
    secrets,
    header: (name) => readHeader(options.headers ?? {}, name),
    fail,
    checkTimestamp(seconds, defaultTolerance) {
      const tolerance = options.tolerance ?? defaultTolerance;
      if (tolerance === false) return;
      if (!Number.isFinite(seconds))
        fail('malformed_header', 'timestamp is not valid');
      if (Math.abs(now - seconds) > tolerance) {
        fail(
          'timestamp_out_of_range',
          `timestamp is more than ${tolerance}s from now`,
        );
      }
    },
  };
  p.verify(options, ctx);
};

/** Like {@link verifyWebhook} but returns `false` instead of throwing. */
export const isValidWebhook = (
  provider: ProviderName | Provider,
  options: VerifyOptions,
): boolean => {
  try {
    verifyWebhook(provider, options);
    return true;
  } catch (err) {
    if (err instanceof WebhookVerificationError) return false;
    throw err;
  }
};

/**
 * Produces the headers a provider would send for `payload`. Handy for tests.
 *
 * @example
 * const headers = signWebhook('github', { payload, secret });
 */
export const signWebhook = (
  provider: ProviderName | Provider,
  options: SignOptions,
): Record<string, string> => {
  const p = resolve(provider);
  if (!p.sign) throw new TypeError(`${p.name}: signing is not supported`);
  return p.sign(options);
};
