import { createHash } from 'node:crypto';

import { hmac, safeEqual } from '../crypto.js';
import type { Provider, VerifyContext, VerifyOptions } from '../types.js';

type Params = Record<string, string | string[]>;

const formParams = (body: Buffer): Params => {
  const params: Params = {};
  for (const [key, value] of new URLSearchParams(body.toString('utf8'))) {
    const existing = params[key];
    if (existing === undefined) params[key] = value;
    else
      params[key] = Array.isArray(existing)
        ? [...existing, value]
        : [existing, value];
  }
  return params;
};

const signedContent = (url: string, params: Params): string =>
  Object.keys(params)
    .sort()
    .reduce((acc, key) => {
      const value = params[key] ?? '';
      const values = Array.isArray(value) ? [...value].sort() : [value];
      return acc + values.map((v) => key + v).join('');
    }, url);

// twilio may sign the url with or without the port, so try both. string-based because
// URL drops default ports
const urlVariants = (url: string): string[] => {
  const schemeEnd = url.indexOf('://');
  if (schemeEnd === -1) return [url];
  const hostStart = schemeEnd + 3;
  const pathStart = url.slice(hostStart).search(/[/?#]/);
  const hostEnd = pathStart === -1 ? url.length : hostStart + pathStart;
  const scheme = url.slice(0, hostStart);
  const host = url.slice(hostStart, hostEnd);
  const rest = url.slice(hostEnd);
  const colon = host.lastIndexOf(':');
  const port = colon === -1 ? '' : host.slice(colon + 1);
  if (port !== '' && /^\d+$/.test(port))
    return [url, scheme + host.slice(0, colon) + rest];
  const defaultPort = scheme.toLowerCase().startsWith('https') ? '443' : '80';
  return [url, `${scheme}${host}:${defaultPort}${rest}`];
};

const isJsonRequest = (url: string) => new URL(url).searchParams.has('bodySHA256');

export const twilio: Provider = {
  name: 'twilio',
  verify(options: VerifyOptions, ctx: VerifyContext) {
    const signature = ctx.header('x-twilio-signature');
    if (signature === undefined)
      ctx.fail('missing_header', 'missing x-twilio-signature header');
    if (!options.url) ctx.fail('missing_url', 'the request url is required');
    if (!URL.canParse(options.url))
      ctx.fail('missing_url', 'the request url is not valid');
    const json = isJsonRequest(options.url);
    const params = json ? {} : (options.params ?? formParams(ctx.body));

    const ok = urlVariants(options.url).some((url) =>
      ctx.secrets.some((secret) =>
        safeEqual(
          hmac('sha1', secret, [signedContent(url, params)], 'base64'),
          signature,
        ),
      ),
    );
    if (!ok) ctx.fail('invalid_signature', 'signature does not match');

    if (json) {
      const expected = new URL(options.url).searchParams.get('bodySHA256') ?? '';
      const actual = createHash('sha256').update(ctx.body).digest('hex');
      if (!safeEqual(actual, expected.toLowerCase())) {
        ctx.fail('invalid_signature', 'body does not match bodySHA256');
      }
    }
  },
  sign(options) {
    if (!options.url) throw new TypeError('twilio: url is required to sign');
    const params = isJsonRequest(options.url)
      ? {}
      : (options.params ?? formParams(Buffer.from(options.payload)));
    return {
      'x-twilio-signature': hmac(
        'sha1',
        options.secret,
        [signedContent(options.url, params)],
        'base64',
      ),
    };
  },
};
