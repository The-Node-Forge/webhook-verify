import {
  isValidWebhook,
  providers,
  signWebhook,
  verifyWebhook,
  WebhookVerificationError,
  type ProviderName,
  type VerifyOptions,
} from '../src/index.js';
import { discordHeaders, ed25519 } from './helpers.js';

const NOW = 1_700_000_000;
const payload = '{"event":"test","amount":4200,"note":"ünïcödé"}';
const secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
const url = 'https://example.com/webhooks?x=1';
const { publicKeyHex, privateKey } = ed25519();
const other = ed25519();

type Case = {
  name: ProviderName;
  signatureHeader: string;
  timestamped: boolean;
  sign: (body: string, key: string, timestamp?: number) => Record<string, string>;
  secret: string;
  otherSecret: string;
  extra?: Partial<VerifyOptions>;
};

const hmacCase = (
  name: ProviderName,
  signatureHeader: string,
  timestamped: boolean,
  extra?: Partial<VerifyOptions>,
): Case => ({
  name,
  signatureHeader,
  timestamped,
  sign: (body, key, timestamp = NOW) =>
    signWebhook(name, { payload: body, secret: key, timestamp, url: extra?.url }),
  secret,
  otherSecret: 'whsec_b3RoZXItc2VjcmV0LW90aGVyLXNlY3JldA==',
  extra,
});

const cases: Case[] = [
  hmacCase('stripe', 'stripe-signature', true),
  hmacCase('github', 'x-hub-signature-256', false),
  hmacCase('slack', 'x-slack-signature', true),
  hmacCase('shopify', 'x-shopify-hmac-sha256', false),
  hmacCase('twilio', 'x-twilio-signature', false, { url }),
  hmacCase('linear', 'linear-signature', true),
  hmacCase('paddle', 'paddle-signature', true),
  hmacCase('square', 'x-square-hmacsha256-signature', false, { url }),
  hmacCase('twitch', 'twitch-eventsub-message-signature', true),
  hmacCase('zoom', 'x-zm-signature', true),
  hmacCase('typeform', 'typeform-signature', false),
  hmacCase('gitlab', 'webhook-signature', true),
  hmacCase('standard-webhooks', 'webhook-signature', true),
  hmacCase('svix', 'webhook-signature', true),
  hmacCase('clerk', 'webhook-signature', true),
  hmacCase('resend', 'webhook-signature', true),
  {
    name: 'discord',
    signatureHeader: 'x-signature-ed25519',
    timestamped: false,
    sign: (body, key, timestamp = NOW) =>
      discordHeaders(
        key === publicKeyHex ? privateKey : other.privateKey,
        body,
        String(timestamp),
      ),
    secret: publicKeyHex,
    otherSecret: other.publicKeyHex,
  },
];

const codeOf = (fn: () => void): string | undefined => {
  try {
    fn();
    return undefined;
  } catch (err) {
    return err instanceof WebhookVerificationError ? err.code : 'unexpected';
  }
};

it('covers every provider', () => {
  expect(cases.map((c) => c.name).sort()).toEqual(Object.keys(providers).sort());
});

describe.each(cases)('$name', (c) => {
  const run = (
    headers: Record<string, string>,
    overrides: Partial<VerifyOptions> = {},
  ) =>
    codeOf(() =>
      verifyWebhook(c.name, {
        payload,
        headers,
        secret: c.secret,
        now: NOW,
        ...c.extra,
        ...overrides,
      }),
    );

  it('accepts a valid signature', () => {
    expect(run(c.sign(payload, c.secret))).toBeUndefined();
  });

  it('accepts Buffer and Uint8Array payloads', () => {
    const headers = c.sign(payload, c.secret);
    expect(run(headers, { payload: Buffer.from(payload) })).toBeUndefined();
    expect(
      run(headers, { payload: new TextEncoder().encode(payload) }),
    ).toBeUndefined();
  });

  it('reads headers in any case and from a Headers object', () => {
    const headers = c.sign(payload, c.secret);
    const upper = Object.fromEntries(
      Object.entries(headers).map(([k, v]) => [k.toUpperCase(), v]),
    );
    expect(run(upper)).toBeUndefined();
    expect(run(new Headers(headers) as never)).toBeUndefined();
    const arrays = Object.fromEntries(
      Object.entries(headers).map(([k, v]) => [k, [v]]),
    );
    expect(run(arrays as never)).toBeUndefined();
  });

  it('rejects a tampered body', () => {
    expect(
      run(c.sign(payload, c.secret), { payload: payload.replace('4200', '4201') }),
    ).toBe('invalid_signature');
  });

  it('rejects the wrong secret', () => {
    expect(run(c.sign(payload, c.otherSecret))).toBe('invalid_signature');
  });

  it('accepts any secret in a rotation list', () => {
    expect(
      run(c.sign(payload, c.secret), { secret: [c.otherSecret, c.secret] }),
    ).toBeUndefined();
  });

  it('rejects a missing signature header', () => {
    const headers = c.sign(payload, c.secret);
    delete headers[c.signatureHeader];
    expect(run(headers)).toBe('missing_header');
  });

  it('rejects a garbled signature', () => {
    const headers = c.sign(payload, c.secret);
    headers[c.signatureHeader] = `${headers[c.signatureHeader]}x`;
    expect(['invalid_signature', 'malformed_header']).toContain(run(headers));
  });

  it('rejects an empty signature header', () => {
    const headers = c.sign(payload, c.secret);
    headers[c.signatureHeader] = '';
    expect(['invalid_signature', 'malformed_header']).toContain(run(headers));
  });

  if (c.timestamped) {
    it('rejects an old timestamp', () => {
      expect(run(c.sign(payload, c.secret, NOW - 3600))).toBe(
        'timestamp_out_of_range',
      );
    });

    it('rejects a timestamp far in the future', () => {
      expect(run(c.sign(payload, c.secret, NOW + 3600))).toBe(
        'timestamp_out_of_range',
      );
    });

    it('allows an old timestamp when the check is off', () => {
      expect(
        run(c.sign(payload, c.secret, NOW - 3600), { tolerance: false }),
      ).toBeUndefined();
    });

    it('honours a custom tolerance', () => {
      const headers = c.sign(payload, c.secret, NOW - 100);
      expect(run(headers, { tolerance: 50 })).toBe('timestamp_out_of_range');
      expect(run(headers, { tolerance: 200 })).toBeUndefined();
    });

    it('checks the signature before the timestamp', () => {
      expect(run(c.sign(payload, c.otherSecret, NOW - 3600))).toBe(
        'invalid_signature',
      );
    });
  }

  it('returns booleans from isValidWebhook', () => {
    const headers = c.sign(payload, c.secret);
    const base = { payload, headers, secret: c.secret, now: NOW, ...c.extra };
    expect(isValidWebhook(c.name, base)).toBe(true);
    expect(isValidWebhook(c.name, { ...base, payload: `${payload} ` })).toBe(false);
  });
});
