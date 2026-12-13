import { createHmacProvider } from './hmac.js';

export const github = createHmacProvider({
  name: 'github',
  signatureHeader: 'x-hub-signature-256',
  prefix: 'sha256=',
  encoding: 'hex',
});

export const slack = createHmacProvider({
  name: 'slack',
  signatureHeader: 'x-slack-signature',
  prefix: 'v0=',
  encoding: 'hex',
  timestamp: { header: 'x-slack-request-timestamp', tolerance: 300 },
  content: ({ body, timestamp }) => [`v0:${timestamp}:`, body],
});

export const shopify = createHmacProvider({
  name: 'shopify',
  signatureHeader: 'x-shopify-hmac-sha256',
  encoding: 'base64',
});

export const typeform = createHmacProvider({
  name: 'typeform',
  signatureHeader: 'typeform-signature',
  prefix: 'sha256=',
  encoding: 'base64',
});

const bodyTimestamp = (body: Buffer): number | undefined => {
  try {
    const value = JSON.parse(body.toString('utf8'))?.webhookTimestamp;
    return typeof value === 'number' ? value / 1000 : undefined;
  } catch {
    return undefined;
  }
};

export const linear = createHmacProvider({
  name: 'linear',
  signatureHeader: 'linear-signature',
  encoding: 'hex',
  timestamp: {
    header: 'linear-timestamp',
    parse: (v) => Number(v) / 1000,
    format: (s) => String(s * 1000),
    tolerance: 60,
    optional: true,
    fallback: bodyTimestamp,
  },
});

export const square = createHmacProvider({
  name: 'square',
  signatureHeader: 'x-square-hmacsha256-signature',
  encoding: 'base64',
  requiresUrl: true,
  content: ({ body, url }) => [url ?? '', body],
});

export const twitch = createHmacProvider({
  name: 'twitch',
  signatureHeader: 'twitch-eventsub-message-signature',
  prefix: 'sha256=',
  encoding: 'hex',
  idHeader: 'twitch-eventsub-message-id',
  timestamp: {
    header: 'twitch-eventsub-message-timestamp',
    parse: (v) => Date.parse(v) / 1000,
    format: (s) => new Date(s * 1000).toISOString(),
    tolerance: 600,
  },
  content: ({ body, id, timestamp }) => [id ?? '', timestamp ?? '', body],
});

export const zoom = createHmacProvider({
  name: 'zoom',
  signatureHeader: 'x-zm-signature',
  prefix: 'v0=',
  encoding: 'hex',
  timestamp: { header: 'x-zm-request-timestamp', tolerance: 300 },
  content: ({ body, timestamp }) => [`v0:${timestamp}:`, body],
});
