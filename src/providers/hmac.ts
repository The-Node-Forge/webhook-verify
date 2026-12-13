import { randomUUID } from 'node:crypto';

import { hmac, safeEqual, type Encoding } from '../crypto.js';
import type {
  Provider,
  SignOptions,
  VerifyContext,
  VerifyOptions,
} from '../types.js';

export interface HmacProviderConfig {
  name: string;
  /** Header that carries the signature. */
  signatureHeader: string;
  algorithm?: 'sha1' | 'sha256';
  encoding: Encoding;
  /** Text before the digest in the header, e.g. `sha256=`. */
  prefix?: string;
  /** Header that carries the message id, when it is part of the signed content. */
  idHeader?: string;
  timestamp?: {
    header: string;
    /** Converts the header value to unix seconds. Defaults to `Number`. */
    parse?: (value: string) => number;
    format?: (seconds: number) => string;
    /** Default max age in seconds, or `false`. */
    tolerance: number | false;
    /** The timestamp isn't signed, so it may be missing when the age check is off. */
    optional?: boolean;
    /** Fallback when the header is missing. */
    fallback?: (body: Buffer) => number | undefined;
  };
  requiresUrl?: boolean;
  /** Builds the signed content. Defaults to the raw body. */
  content?: (parts: SignedParts) => (string | Buffer)[];
}

export interface SignedParts {
  body: Buffer;
  timestamp?: string;
  id?: string;
  url?: string;
}

/** Builds a provider for the common "HMAC of some headers plus the body" scheme. */
export const createHmacProvider = (config: HmacProviderConfig): Provider => {
  const { algorithm = 'sha256', encoding, prefix = '' } = config;
  const content = config.content ?? ((p: SignedParts) => [p.body]);
  const normalize = (digest: string) =>
    encoding === 'hex' ? digest.toLowerCase() : digest;

  return {
    name: config.name,
    verify(options: VerifyOptions, ctx: VerifyContext) {
      const raw = ctx.header(config.signatureHeader);
      if (raw === undefined)
        ctx.fail('missing_header', `missing ${config.signatureHeader} header`);
      if (!raw.startsWith(prefix)) {
        ctx.fail(
          'malformed_header',
          `${config.signatureHeader} should start with "${prefix}"`,
        );
      }
      const received = normalize(raw.slice(prefix.length).trim());

      let id: string | undefined;
      if (config.idHeader) {
        id = ctx.header(config.idHeader);
        if (id === undefined)
          ctx.fail('missing_header', `missing ${config.idHeader} header`);
      }

      let timestamp: string | undefined;
      let seconds: number | undefined;
      if (config.timestamp) {
        const { header, parse = Number, fallback } = config.timestamp;
        timestamp = ctx.header(header);
        if (timestamp !== undefined) seconds = parse(timestamp);
        else seconds = fallback?.(ctx.body);
        const disabled = (options.tolerance ?? config.timestamp.tolerance) === false;
        if (seconds === undefined && !(config.timestamp.optional && disabled)) {
          ctx.fail('missing_header', `missing ${header} header`);
        }
        if (seconds !== undefined && !Number.isFinite(seconds)) {
          ctx.fail('malformed_header', `${header} is not a valid timestamp`);
        }
      }

      if (config.requiresUrl && !options.url)
        ctx.fail('missing_url', 'the request url is required');

      const parts = content({ body: ctx.body, timestamp, id, url: options.url });
      const ok = ctx.secrets.some((secret) =>
        safeEqual(hmac(algorithm, secret, parts, encoding), received),
      );
      if (!ok) ctx.fail('invalid_signature', 'signature does not match');

      if (config.timestamp && seconds !== undefined) {
        ctx.checkTimestamp(seconds, config.timestamp.tolerance);
      }
    },
    sign(options: SignOptions) {
      const body = Buffer.from(options.payload);
      const headers: Record<string, string> = {};
      let timestamp: string | undefined;
      if (config.timestamp) {
        const seconds = options.timestamp ?? Math.floor(Date.now() / 1000);
        timestamp = (config.timestamp.format ?? String)(seconds);
        headers[config.timestamp.header] = timestamp;
      }
      let id: string | undefined;
      if (config.idHeader) {
        id = options.id ?? randomUUID();
        headers[config.idHeader] = id;
      }
      const parts = content({ body, timestamp, id, url: options.url });
      headers[config.signatureHeader] =
        prefix + hmac(algorithm, options.secret, parts, encoding);
      return headers;
    },
  };
};
