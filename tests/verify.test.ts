import { createHmac } from 'node:crypto';

import {
  createHmacProvider,
  createStandardWebhooksProvider,
  isValidWebhook,
  signWebhook,
  verifyWebhook,
  WebhookVerificationError,
  type Provider,
} from '../src/index.js';
import { discordHeaders, ed25519, now } from './helpers.js';

const payload = '{"ok":true}';
const secret = 'shhh';

const codeOf = (fn: () => void) => {
  try {
    fn();
    return undefined;
  } catch (err) {
    if (err instanceof WebhookVerificationError) return err.code;
    throw err;
  }
};

describe('input validation', () => {
  const headers = signWebhook('github', { payload, secret });

  it('rejects unknown providers', () => {
    expect(
      codeOf(() => verifyWebhook('nope' as never, { payload, headers, secret })),
    ).toBe('unknown_provider');
    expect(
      codeOf(() => verifyWebhook('toString' as never, { payload, headers, secret })),
    ).toBe('unknown_provider');
  });

  it('rejects a parsed body with a helpful message', () => {
    expect(() =>
      verifyWebhook('github', { payload: { ok: true } as never, headers, secret }),
    ).toThrow(/raw body/);
  });

  it('requires a secret', () => {
    expect(
      codeOf(() => verifyWebhook('github', { payload, headers, secret: '' })),
    ).toBe('missing_secret');
    expect(
      codeOf(() => verifyWebhook('github', { payload, headers, secret: [] })),
    ).toBe('missing_secret');
  });

  it('skips empty secrets in a rotation list', () => {
    expect(
      isValidWebhook('github', { payload, headers, secret: ['', secret] }),
    ).toBe(true);
  });

  it('treats missing headers as missing', () => {
    expect(
      codeOf(() =>
        verifyWebhook('github', { payload, headers: undefined as never, secret }),
      ),
    ).toBe('missing_header');
  });

  it('exposes the provider and code on errors', () => {
    try {
      verifyWebhook('github', { payload: 'x', headers, secret });
    } catch (err) {
      expect(err).toBeInstanceOf(WebhookVerificationError);
      expect(err).toMatchObject({ code: 'invalid_signature', provider: 'github' });
      expect((err as Error).message).toMatch(/^github: /);
    }
    expect.assertions(3);
  });

  it('only swallows verification errors in isValidWebhook', () => {
    const broken: Provider = {
      name: 'broken',
      verify: () => {
        throw new RangeError('boom');
      },
    };
    expect(() => isValidWebhook(broken, { payload, headers, secret })).toThrow(
      RangeError,
    );
  });

  it('refuses to sign for providers that cannot', () => {
    expect(() => signWebhook('discord', { payload, secret })).toThrow(
      /not supported/,
    );
  });
});

describe('github', () => {
  it('rejects a header without the sha256= prefix', () => {
    const sig = createHmac('sha256', secret).update(payload).digest('hex');
    expect(
      codeOf(() =>
        verifyWebhook('github', {
          payload,
          secret,
          headers: { 'x-hub-signature-256': sig },
        }),
      ),
    ).toBe('malformed_header');
  });

  it('accepts an upper-case hex digest', () => {
    const sig = createHmac('sha256', secret)
      .update(payload)
      .digest('hex')
      .toUpperCase();
    expect(
      isValidWebhook('github', {
        payload,
        secret,
        headers: { 'x-hub-signature-256': `sha256=${sig}` },
      }),
    ).toBe(true);
  });
});

describe('stripe', () => {
  const sig = (s: string, t: number) =>
    createHmac('sha256', s).update(`${t}.${payload}`).digest('hex');

  it('accepts any of several v1 signatures and ignores v0', () => {
    const t = now();
    const header = `t=${t},v0=${sig(secret, t)},v1=${sig('old', t)},v1=${sig(secret, t)}`;
    expect(
      isValidWebhook('stripe', {
        payload,
        secret,
        headers: { 'stripe-signature': header },
      }),
    ).toBe(true);
  });

  it('does not accept a v0-only header', () => {
    const t = now();
    expect(
      codeOf(() =>
        verifyWebhook('stripe', {
          payload,
          secret,
          headers: { 'stripe-signature': `t=${t},v0=${sig(secret, t)}` },
        }),
      ),
    ).toBe('malformed_header');
  });

  it.each(['v1=abc', 't=abc,v1=abc', 't=,v1=abc', 'garbage'])(
    'rejects malformed header %s',
    (h) => {
      expect(
        codeOf(() =>
          verifyWebhook('stripe', {
            payload,
            secret,
            headers: { 'stripe-signature': h },
          }),
        ),
      ).toBe('malformed_header');
    },
  );
});

describe('paddle', () => {
  it('accepts any of several h1 signatures during rotation', () => {
    const ts = now();
    const h = (s: string) =>
      createHmac('sha256', s).update(`${ts}:${payload}`).digest('hex');
    const header = `ts=${ts};h1=${h('old')};h1=${h(secret)}`;
    expect(
      isValidWebhook('paddle', {
        payload,
        secret,
        headers: { 'paddle-signature': header },
      }),
    ).toBe(true);
  });

  it('uses a 5 second default tolerance', () => {
    const headers = signWebhook('paddle', {
      payload,
      secret,
      timestamp: now() - 10,
    });
    expect(codeOf(() => verifyWebhook('paddle', { payload, secret, headers }))).toBe(
      'timestamp_out_of_range',
    );
  });
});

describe('standard webhooks', () => {
  const key = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';

  it('accepts one valid signature among several and ignores other versions', () => {
    const headers = signWebhook('standard-webhooks', { payload, secret: key });
    headers['webhook-signature'] =
      `v2,abc v1,bm9wZQ== ${headers['webhook-signature']}`;
    expect(
      isValidWebhook('standard-webhooks', { payload, secret: key, headers }),
    ).toBe(true);
  });

  it('reads svix- prefixed headers', () => {
    const signed = signWebhook('svix', { payload, secret: key });
    const headers = Object.fromEntries(
      Object.entries(signed).map(([k, v]) => [k.replace('webhook-', 'svix-'), v]),
    );
    expect(isValidWebhook('svix', { payload, secret: key, headers })).toBe(true);
  });

  it('accepts a secret without the whsec_ prefix', () => {
    const headers = signWebhook('standard-webhooks', { payload, secret: key });
    expect(
      isValidWebhook('standard-webhooks', {
        payload,
        secret: key.slice(6),
        headers,
      }),
    ).toBe(true);
  });

  it.each([
    ['webhook-id', 'missing_header'],
    ['webhook-timestamp', 'missing_header'],
  ])('requires %s', (header, code) => {
    const headers = signWebhook('standard-webhooks', { payload, secret: key });
    delete headers[header];
    expect(
      codeOf(() =>
        verifyWebhook('standard-webhooks', { payload, secret: key, headers }),
      ),
    ).toBe(code);
  });

  it('rejects a non-numeric timestamp', () => {
    const headers = signWebhook('standard-webhooks', { payload, secret: key });
    headers['webhook-timestamp'] = '2024-01-01';
    expect(
      codeOf(() =>
        verifyWebhook('standard-webhooks', { payload, secret: key, headers }),
      ),
    ).toBe('malformed_header');
  });

  it('rejects a header with no v1 entries', () => {
    const headers = signWebhook('standard-webhooks', { payload, secret: key });
    headers['webhook-signature'] = 'v2,abc';
    expect(
      codeOf(() =>
        verifyWebhook('standard-webhooks', { payload, secret: key, headers }),
      ),
    ).toBe('malformed_header');
  });

  it('builds named providers', () => {
    const liveblocks = createStandardWebhooksProvider('liveblocks');
    const headers = signWebhook(liveblocks, { payload, secret: key, id: 'msg_x' });
    expect(headers['webhook-id']).toBe('msg_x');
    expect(isValidWebhook(liveblocks, { payload, secret: key, headers })).toBe(true);
  });
});

describe('gitlab', () => {
  it('compares the plain secret token', () => {
    const headers = { 'x-gitlab-token': 'token-123' };
    expect(isValidWebhook('gitlab', { payload, secret: 'token-123', headers })).toBe(
      true,
    );
    expect(
      codeOf(() => verifyWebhook('gitlab', { payload, secret: 'other', headers })),
    ).toBe('invalid_signature');
  });
});

describe('twilio', () => {
  const token = 'tw-token';

  it('requires a url', () => {
    expect(
      codeOf(() =>
        verifyWebhook('twilio', {
          payload,
          secret: token,
          headers: { 'x-twilio-signature': 'x' },
        }),
      ),
    ).toBe('missing_url');
    expect(() => signWebhook('twilio', { payload, secret: token })).toThrow(/url/);
  });

  it('accepts the url with or without the default port', () => {
    const headers = signWebhook('twilio', {
      payload: 'a=1',
      secret: token,
      url: 'https://x.io:443/hook',
    });
    expect(
      isValidWebhook('twilio', {
        payload: 'a=1',
        secret: token,
        headers,
        url: 'https://x.io/hook',
      }),
    ).toBe(true);
    const noPort = signWebhook('twilio', {
      payload: 'a=1',
      secret: token,
      url: 'https://x.io/hook',
    });
    expect(
      isValidWebhook('twilio', {
        payload: 'a=1',
        secret: token,
        headers: noPort,
        url: 'https://x.io:443/hook',
      }),
    ).toBe(true);
  });

  it('handles repeated form params', () => {
    const body = 'b=2&a=1&a=0';
    const headers = signWebhook('twilio', {
      payload: body,
      secret: token,
      url: 'https://x.io/h',
    });
    expect(
      isValidWebhook('twilio', {
        payload: body,
        secret: token,
        headers,
        url: 'https://x.io/h',
      }),
    ).toBe(true);
    expect(
      isValidWebhook('twilio', {
        payload: 'b=2&a=1&a=9',
        secret: token,
        headers,
        url: 'https://x.io/h',
      }),
    ).toBe(false);
  });
});

describe('linear', () => {
  const sig = createHmac('sha256', secret).update(payload).digest('hex');

  it('falls back to webhookTimestamp in the body', () => {
    const body = JSON.stringify({ action: 'create', webhookTimestamp: Date.now() });
    const s = createHmac('sha256', secret).update(body).digest('hex');
    expect(
      isValidWebhook('linear', {
        payload: body,
        secret,
        headers: { 'linear-signature': s },
      }),
    ).toBe(true);
    const stale = JSON.stringify({
      action: 'create',
      webhookTimestamp: Date.now() - 120_000,
    });
    const s2 = createHmac('sha256', secret).update(stale).digest('hex');
    expect(
      codeOf(() =>
        verifyWebhook('linear', {
          payload: stale,
          secret,
          headers: { 'linear-signature': s2 },
        }),
      ),
    ).toBe('timestamp_out_of_range');
  });

  it('requires a timestamp unless the check is off', () => {
    const headers = { 'linear-signature': sig };
    expect(codeOf(() => verifyWebhook('linear', { payload, secret, headers }))).toBe(
      'missing_header',
    );
    expect(
      isValidWebhook('linear', { payload, secret, headers, tolerance: false }),
    ).toBe(true);
    expect(
      isValidWebhook('linear', {
        payload: 'not json',
        secret,
        headers,
        tolerance: false,
      }),
    ).toBe(false);
  });

  it('rejects a non-numeric timestamp header', () => {
    expect(
      codeOf(() =>
        verifyWebhook('linear', {
          payload,
          secret,
          headers: { 'linear-signature': sig, 'linear-timestamp': 'soon' },
        }),
      ),
    ).toBe('malformed_header');
  });
});

describe('slack', () => {
  it('requires the timestamp even with the age check off, since it is signed', () => {
    const headers = signWebhook('slack', { payload, secret });
    delete headers['x-slack-request-timestamp'];
    expect(
      codeOf(() =>
        verifyWebhook('slack', { payload, secret, headers, tolerance: false }),
      ),
    ).toBe('missing_header');
  });
});

describe('twitch', () => {
  it('requires the message id', () => {
    const headers = signWebhook('twitch', { payload, secret });
    delete headers['twitch-eventsub-message-id'];
    expect(codeOf(() => verifyWebhook('twitch', { payload, secret, headers }))).toBe(
      'missing_header',
    );
  });

  it('sends an ISO timestamp', () => {
    const headers = signWebhook('twitch', { payload, secret, timestamp: 0 });
    expect(headers['twitch-eventsub-message-timestamp']).toBe(
      '1970-01-01T00:00:00.000Z',
    );
  });
});

describe('discord', () => {
  const { publicKeyHex, privateKey } = ed25519();

  it('rejects a secret that is not a public key', () => {
    const headers = discordHeaders(privateKey, payload, String(now()));
    expect(
      codeOf(() =>
        verifyWebhook('discord', { payload, secret: 'not-a-key', headers }),
      ),
    ).toBe('missing_secret');
  });

  it('requires the timestamp header', () => {
    const headers: Record<string, string> = discordHeaders(
      privateKey,
      payload,
      String(now()),
    );
    delete headers['x-signature-timestamp'];
    expect(
      codeOf(() =>
        verifyWebhook('discord', { payload, secret: publicKeyHex, headers }),
      ),
    ).toBe('missing_header');
  });

  it('only checks age when a tolerance is given', () => {
    const headers = discordHeaders(privateKey, payload, String(now() - 3600));
    expect(
      isValidWebhook('discord', { payload, secret: publicKeyHex, headers }),
    ).toBe(true);
    expect(
      codeOf(() =>
        verifyWebhook('discord', {
          payload,
          secret: publicKeyHex,
          headers,
          tolerance: 300,
        }),
      ),
    ).toBe('timestamp_out_of_range');
  });

  it('rejects a timestamp that is not a number when checking age', () => {
    const headers = discordHeaders(privateKey, payload, 'soon');
    expect(
      codeOf(() =>
        verifyWebhook('discord', {
          payload,
          secret: publicKeyHex,
          headers,
          tolerance: 300,
        }),
      ),
    ).toBe('malformed_header');
  });
});

describe('createHmacProvider', () => {
  const acme = createHmacProvider({
    name: 'acme',
    signatureHeader: 'x-acme-signature',
    algorithm: 'sha1',
    encoding: 'base64',
    prefix: 'sha1=',
  });

  it('verifies a custom scheme', () => {
    const sig = createHmac('sha1', secret).update(payload).digest('base64');
    expect(
      isValidWebhook(acme, {
        payload,
        secret,
        headers: { 'x-acme-signature': `sha1=${sig}` },
      }),
    ).toBe(true);
    expect(signWebhook(acme, { payload, secret })).toEqual({
      'x-acme-signature': `sha1=${sig}`,
    });
  });
});
