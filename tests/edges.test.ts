import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import express from 'express';
import Fastify from 'fastify';
import Koa from 'koa';

import {
  isValidWebhook,
  signWebhook,
  verifyWebhook,
  type Provider,
} from '../src/index.js';
import { expressWebhook } from '../src/middleware/express.js';
import { fastifyWebhook } from '../src/middleware/fastify.js';
import { koaWebhook } from '../src/middleware/koa.js';
import { withWebhook } from '../src/middleware/web.js';

const secret = 'edge-secret';

const exploding: Provider = {
  name: 'exploding',
  verify: () => {
    throw new RangeError('boom');
  },
};

const serve = async (handler: Parameters<typeof createServer>[1]) => {
  const server = createServer(handler);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  return { base: `http://127.0.0.1:${port}`, close: () => server.close() };
};

describe('middleware edge cases', () => {
  it('works on a plain node server and builds the url without express', async () => {
    const mw = expressWebhook('twilio', { secret });
    const { base, close } = await serve((req, res) =>
      mw(req, res, () => res.end(JSON.stringify((req as { body?: unknown }).body))),
    );
    const body = 'A=1';
    const headers = signWebhook('twilio', {
      payload: body,
      secret,
      url: `${base}/t`,
    });
    const res = await fetch(`${base}/t`, { method: 'POST', body, headers });
    expect(res.status).toBe(200);
    expect(await res.json()).toBe(body);
    close();
  });

  it('keeps invalid json as text', async () => {
    const app = express();
    app.post('/h', expressWebhook('github', { secret }), (req, res) =>
      res.json({ body: req.body }),
    );
    const { base, close } = await serve(app);
    const payload = 'not json';
    const res = await fetch(`${base}/h`, {
      method: 'POST',
      body: payload,
      headers: {
        'content-type': 'application/json',
        ...signWebhook('github', { payload, secret }),
      },
    });
    expect(await res.json()).toEqual({ body: payload });
    close();
  });

  it('passes unexpected errors on in express', async () => {
    const app = express();
    app.post('/h', expressWebhook(exploding, { secret }), (_req, res) =>
      res.end('ok'),
    );
    app.use(
      (
        err: Error,
        _req: express.Request,
        res: express.Response,
        _next: express.NextFunction,
      ) => {
        res.status(500).end(err.message);
      },
    );
    const { base, close } = await serve(app);
    const res = await fetch(`${base}/h`, { method: 'POST', body: 'x' });
    expect(res.status).toBe(500);
    expect(await res.text()).toBe('boom');
    close();
  });

  it('rethrows unexpected errors in koa', async () => {
    const app = new Koa();
    app.silent = true;
    app.use(koaWebhook(exploding, { secret }));
    const { base, close } = await serve(app.callback());
    const res = await fetch(`${base}/h`, { method: 'POST', body: 'x' });
    expect(res.status).toBe(500);
    close();
  });

  it('explains a parsed body without rawBody in koa', async () => {
    const app = new Koa();
    app.use(async (ctx, next) => {
      Object.assign(ctx.request, { body: { already: 'parsed' } });
      await next();
    });
    app.use(koaWebhook('github', { secret }));
    const { base, close } = await serve(app.callback());
    const res = await fetch(`${base}/h`, { method: 'POST', body: '{}' });
    expect(await res.json()).toEqual({ error: 'invalid_payload' });
    close();
  });

  it('rethrows unexpected errors in fastify', async () => {
    const app = Fastify();
    app.register(async (scope) => {
      await scope.register(fastifyWebhook(exploding, { secret }));
      scope.post('/h', async () => 'ok');
    });
    const base = await app.listen({ port: 0, host: '127.0.0.1' });
    const res = await fetch(`${base}/h`, { method: 'POST', body: 'x' });
    expect(res.status).toBe(500);
    await app.close();
  });

  it('rethrows unexpected errors from withWebhook', async () => {
    const route = withWebhook(exploding, { secret }, () => new Response('ok'));
    await expect(
      route(new Request('https://x.io', { method: 'POST', body: 'x' })),
    ).rejects.toThrow(RangeError);
  });

  it('handles a request with no body in withWebhook', async () => {
    const route = withWebhook('github', { secret }, () => new Response('ok'));
    const res = await route(new Request('https://x.io', { method: 'POST' }));
    expect(await res.json()).toEqual({ error: 'missing_header' });
  });
});

describe('provider edge cases', () => {
  it('rejects an unparseable twilio url', () => {
    expect(() =>
      verifyWebhook('twilio', {
        payload: '',
        secret,
        url: 'not a url',
        headers: { 'x-twilio-signature': 'x' },
      }),
    ).toThrow(expect.objectContaining({ code: 'missing_url' }));
  });

  it('tries port 80 for http twilio urls', () => {
    const headers = signWebhook('twilio', {
      payload: 'a=1',
      secret,
      url: 'http://x.io:80/h',
    });
    expect(
      isValidWebhook('twilio', {
        payload: 'a=1',
        secret,
        headers,
        url: 'http://x.io/h',
      }),
    ).toBe(true);
  });

  it('handles ipv6 hosts when trying ports', () => {
    const headers = signWebhook('twilio', {
      payload: 'a=1',
      secret,
      url: 'https://[::1]:443/h',
    });
    expect(
      isValidWebhook('twilio', {
        payload: 'a=1',
        secret,
        headers,
        url: 'https://[::1]/h',
      }),
    ).toBe(true);
  });

  it('stays fast on hostile urls', () => {
    const url = `a://${'"'.repeat(100_000)}\n`;
    const start = performance.now();
    isValidWebhook('twilio', {
      payload: '',
      secret,
      url,
      headers: { 'x-twilio-signature': 'x' },
    });
    expect(performance.now() - start).toBeLessThan(500);
  });

  it('signs json twilio requests over the url only', () => {
    const url = 'https://x.io/h?bodySHA256=abc';
    expect(signWebhook('twilio', { payload: 'ignored', secret, url })).toEqual(
      signWebhook('twilio', { payload: 'different', secret, url }),
    );
  });

  it('accepts explicit twilio params with arrays', () => {
    const params = { b: ['2', '1'], a: '0' };
    const headers = signWebhook('twilio', {
      payload: '',
      secret,
      params,
      url: 'https://x.io/h',
    });
    expect(
      isValidWebhook('twilio', {
        payload: '',
        secret,
        params,
        headers,
        url: 'https://x.io/h',
      }),
    ).toBe(true);
  });

  it('writes linear timestamps in milliseconds', () => {
    expect(
      signWebhook('linear', { payload: '{}', secret, timestamp: 2 })[
        'linear-timestamp'
      ],
    ).toBe('2000');
  });

  it('ignores a non-numeric webhookTimestamp in a linear body', () => {
    const payload = JSON.stringify({ webhookTimestamp: 'soon' });
    const headers = signWebhook('linear', { payload, secret });
    delete headers['linear-timestamp'];
    expect(() => verifyWebhook('linear', { payload, secret, headers })).toThrow(
      expect.objectContaining({ code: 'missing_header' }),
    );
  });
});
