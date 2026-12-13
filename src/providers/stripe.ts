import { hmac, safeEqual } from '../crypto.js';
import type { Provider, VerifyContext, VerifyOptions } from '../types.js';

const parse = (header: string, separator: string) => {
  const values = new Map<string, string[]>();
  for (const item of header.split(separator)) {
    const index = item.indexOf('=');
    if (index === -1) continue;
    const key = item.slice(0, index).trim();
    values.set(key, [...(values.get(key) ?? []), item.slice(index + 1).trim()]);
  }
  return values;
};

/** `t=<ts>,v1=<hex>[,v1=...]` over `${t}.${body}`. Paddle uses the same shape with `;`, `ts`, `h1` and `:`. */
const createTimestampedProvider = (config: {
  name: string;
  header: string;
  separator: string;
  timestampKey: string;
  signatureKey: string;
  joiner: string;
  tolerance: number;
}): Provider => ({
  name: config.name,
  verify(_options: VerifyOptions, ctx: VerifyContext) {
    const raw = ctx.header(config.header);
    if (raw === undefined)
      ctx.fail('missing_header', `missing ${config.header} header`);
    const values = parse(raw, config.separator);
    const timestamp = values.get(config.timestampKey)?.[0];
    const signatures = (values.get(config.signatureKey) ?? []).map((s) =>
      s.toLowerCase(),
    );
    if (!timestamp || !/^\d+$/.test(timestamp) || signatures.length === 0) {
      ctx.fail(
        'malformed_header',
        `${config.header} needs ${config.timestampKey}= and ${config.signatureKey}=`,
      );
    }
    const ok = ctx.secrets.some((secret) => {
      const expected = hmac(
        'sha256',
        secret,
        [`${timestamp}${config.joiner}`, ctx.body],
        'hex',
      );
      return signatures.some((s) => safeEqual(expected, s));
    });
    if (!ok) ctx.fail('invalid_signature', 'signature does not match');
    ctx.checkTimestamp(Number(timestamp), config.tolerance);
  },
  sign(options) {
    const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000);
    const sig = hmac(
      'sha256',
      options.secret,
      [`${timestamp}${config.joiner}`, Buffer.from(options.payload)],
      'hex',
    );
    return {
      [config.header]: `${config.timestampKey}=${timestamp}${config.separator}${config.signatureKey}=${sig}`,
    };
  },
});

export const stripe = createTimestampedProvider({
  name: 'stripe',
  header: 'stripe-signature',
  separator: ',',
  timestampKey: 't',
  signatureKey: 'v1',
  joiner: '.',
  tolerance: 300,
});

export const paddle = createTimestampedProvider({
  name: 'paddle',
  header: 'paddle-signature',
  separator: ';',
  timestampKey: 'ts',
  signatureKey: 'h1',
  joiner: ':',
  tolerance: 5,
});
