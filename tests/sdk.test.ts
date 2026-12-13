import { isValidSlackRequest } from '@slack/bolt';
import { Paddle } from '@paddle/paddle-node-sdk';
import { verifyKey } from 'discord-interactions';
import { createHash } from 'node:crypto';
import { Webhook } from 'standardwebhooks';
import Stripe from 'stripe';
import twilioSdk from 'twilio';

import { isValidWebhook, signWebhook, verifyWebhook } from '../src/index.js';
import { discordHeaders, ed25519, now } from './helpers.js';

// cross-checks against each provider's official sdk, in both directions
const payload = JSON.stringify({
  id: 'evt_1',
  object: 'event',
  type: 'test',
  data: {},
});

describe('stripe sdk', () => {
  const stripe = new Stripe('sk_test_123');
  const secret = 'whsec_test_secret';

  it('accepts headers the sdk generates', () => {
    const header = stripe.webhooks.generateTestHeaderString({ payload, secret });
    expect(
      isValidWebhook('stripe', {
        payload,
        secret,
        headers: { 'stripe-signature': header },
      }),
    ).toBe(true);
  });

  it('produces headers the sdk accepts', () => {
    const headers = signWebhook('stripe', { payload, secret });
    expect(() =>
      stripe.webhooks.constructEvent(payload, headers['stripe-signature']!, secret),
    ).not.toThrow();
  });

  it('rejects what the sdk rejects', () => {
    const header = stripe.webhooks.generateTestHeaderString({ payload, secret });
    const tampered = payload.replace('evt_1', 'evt_2');
    expect(() => stripe.webhooks.constructEvent(tampered, header, secret)).toThrow();
    expect(
      isValidWebhook('stripe', {
        payload: tampered,
        secret,
        headers: { 'stripe-signature': header },
      }),
    ).toBe(false);
  });
});

describe('standardwebhooks sdk', () => {
  const secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
  const wh = new Webhook(secret);

  it('accepts signatures the sdk generates', () => {
    const ts = now();
    const signature = wh.sign('msg_1', new Date(ts * 1000), payload);
    const headers = {
      'webhook-id': 'msg_1',
      'webhook-timestamp': String(ts),
      'webhook-signature': signature,
    };
    expect(isValidWebhook('standard-webhooks', { payload, secret, headers })).toBe(
      true,
    );
  });

  it('produces headers the sdk accepts', () => {
    const headers = signWebhook('standard-webhooks', { payload, secret });
    expect(() => wh.verify(payload, headers)).not.toThrow();
  });
});

describe('twilio sdk', () => {
  const token = '12345';
  const url = 'https://mycompany.com/myapp.php?foo=1&bar=2';
  const params = {
    CallSid: 'CA1234567890ABCDE',
    Caller: '+12349013030',
    Digits: '1234',
    From: '+12349013030',
    To: '+18005551212',
  };

  it('agrees on form-encoded requests', () => {
    const signature = twilioSdk.getExpectedTwilioSignature(token, url, params);
    expect(
      isValidWebhook('twilio', {
        payload: '',
        params,
        url,
        secret: token,
        headers: { 'x-twilio-signature': signature },
      }),
    ).toBe(true);
    const ours = signWebhook('twilio', { payload: '', params, url, secret: token });
    expect(
      twilioSdk.validateRequest(token, ours['x-twilio-signature']!, url, params),
    ).toBe(true);
  });

  it('parses params from a form body', () => {
    const body = new URLSearchParams(params).toString();
    const signature = twilioSdk.getExpectedTwilioSignature(token, url, params);
    expect(
      isValidWebhook('twilio', {
        payload: body,
        url,
        secret: token,
        headers: { 'x-twilio-signature': signature },
      }),
    ).toBe(true);
  });

  it('agrees on json requests signed with bodySHA256', () => {
    const body = '{"property": "value", "boolean": true}';
    const hash = createHash('sha256').update(body).digest('hex');
    const jsonUrl = `https://mycompany.com/myapp.php?bodySHA256=${hash}`;
    const signature = twilioSdk.getExpectedTwilioSignature(token, jsonUrl, {});
    expect(twilioSdk.validateRequestWithBody(token, signature, jsonUrl, body)).toBe(
      true,
    );
    expect(
      isValidWebhook('twilio', {
        payload: body,
        url: jsonUrl,
        secret: token,
        headers: { 'x-twilio-signature': signature },
      }),
    ).toBe(true);
    expect(
      isValidWebhook('twilio', {
        payload: `${body} `,
        url: jsonUrl,
        secret: token,
        headers: { 'x-twilio-signature': signature },
      }),
    ).toBe(false);
  });
});

describe('discord-interactions sdk', () => {
  it('agrees on valid and tampered requests', async () => {
    const { publicKeyHex, privateKey } = ed25519();
    const ts = String(now());
    const headers = discordHeaders(privateKey, payload, ts);
    const sig = headers['x-signature-ed25519'];
    expect(await verifyKey(payload, sig, ts, publicKeyHex)).toBe(true);
    expect(
      isValidWebhook('discord', { payload, secret: publicKeyHex, headers }),
    ).toBe(true);
    expect(await verifyKey(`${payload} `, sig, ts, publicKeyHex)).toBe(false);
    expect(
      isValidWebhook('discord', {
        payload: `${payload} `,
        secret: publicKeyHex,
        headers,
      }),
    ).toBe(false);
  });
});

describe('paddle sdk', () => {
  const paddle = new Paddle('pdl_sdbx_apikey_01abc');
  const secret = 'pdl_ntfset_01abc_secret';

  it('produces headers the sdk accepts', async () => {
    const headers = signWebhook('paddle', { payload, secret });
    expect(
      await paddle.webhooks.isSignatureValid(
        payload,
        secret,
        headers['paddle-signature']!,
      ),
    ).toBe(true);
    expect(
      await paddle.webhooks.isSignatureValid(
        `${payload} `,
        secret,
        headers['paddle-signature']!,
      ),
    ).toBe(false);
  });
});

describe('slack sdk', () => {
  const signingSecret = '8f742231b10e8888abcd99yyyzzz85a5';

  it('produces headers the sdk accepts', () => {
    const body = 'token=xyz&team_id=T1&command=%2Fwebbot';
    const headers = signWebhook('slack', { payload: body, secret: signingSecret });
    expect(
      isValidSlackRequest({
        signingSecret,
        body,
        headers: {
          'x-slack-signature': headers['x-slack-signature']!,
          'x-slack-request-timestamp': Number(headers['x-slack-request-timestamp']),
        },
      }),
    ).toBe(true);
    expect(() =>
      verifyWebhook('slack', { payload: body, secret: signingSecret, headers }),
    ).not.toThrow();
  });
});
