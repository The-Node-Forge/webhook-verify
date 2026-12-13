import { randomUUID } from 'node:crypto';

import { hmac, safeEqual } from '../crypto.js';
import type { Provider, VerifyContext, VerifyOptions } from '../types.js';

const secretKey = (secret: string): Buffer =>
  Buffer.from(
    secret.startsWith('whsec_') ? secret.slice('whsec_'.length) : secret,
    'base64',
  );

const headerSet = (ctx: VerifyContext) => {
  for (const prefix of ['webhook', 'svix']) {
    const signature = ctx.header(`${prefix}-signature`);
    if (signature !== undefined) {
      return {
        prefix,
        signature,
        id: ctx.header(`${prefix}-id`),
        timestamp: ctx.header(`${prefix}-timestamp`),
      };
    }
  }
  return ctx.fail('missing_header', 'missing webhook-signature header');
};

/** Standard Webhooks, used by Svix, Clerk, Resend, Liveblocks, GitLab signing tokens and others. */
export const createStandardWebhooksProvider = (name: string): Provider => ({
  name,
  verify(_options: VerifyOptions, ctx: VerifyContext) {
    const { prefix, signature, id, timestamp } = headerSet(ctx);
    if (id === undefined) ctx.fail('missing_header', `missing ${prefix}-id header`);
    if (timestamp === undefined)
      ctx.fail('missing_header', `missing ${prefix}-timestamp header`);
    if (!/^\d+$/.test(timestamp)) {
      ctx.fail('malformed_header', `${prefix}-timestamp is not a valid timestamp`);
    }
    const received = signature
      .split(' ')
      .map((entry) => entry.split(','))
      .filter(([version, sig]) => version === 'v1' && sig)
      .map(([, sig]) => sig as string);
    if (received.length === 0) {
      ctx.fail('malformed_header', `${prefix}-signature has no v1 signatures`);
    }
    const ok = ctx.secrets.some((secret) => {
      const expected = hmac(
        'sha256',
        secretKey(secret),
        [`${id}.${timestamp}.`, ctx.body],
        'base64',
      );
      return received.some((s) => safeEqual(expected, s));
    });
    if (!ok) ctx.fail('invalid_signature', 'signature does not match');
    ctx.checkTimestamp(Number(timestamp), 300);
  },
  sign(options) {
    const id = options.id ?? `msg_${randomUUID()}`;
    const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000);
    const sig = hmac(
      'sha256',
      secretKey(options.secret),
      [`${id}.${timestamp}.`, Buffer.from(options.payload)],
      'base64',
    );
    return {
      'webhook-id': id,
      'webhook-timestamp': String(timestamp),
      'webhook-signature': `v1,${sig}`,
    };
  },
});

export const standardWebhooks = createStandardWebhooksProvider('standard-webhooks');

/** GitLab signing tokens follow Standard Webhooks; the older secret token is a plain header. */
export const gitlab: Provider = {
  name: 'gitlab',
  verify(options: VerifyOptions, ctx: VerifyContext) {
    const token = ctx.header('x-gitlab-token');
    if (token !== undefined && ctx.header('webhook-signature') === undefined) {
      if (!ctx.secrets.some((secret) => safeEqual(secret, token))) {
        ctx.fail('invalid_signature', 'token does not match');
      }
      return;
    }
    standardWebhooks.verify(options, ctx);
  },
  sign: standardWebhooks.sign,
};
