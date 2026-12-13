import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import express from 'express';
import Fastify from 'fastify';
import Koa from 'koa';

import { signWebhook } from '../src/index.js';
import { expressWebhook } from '../src/middleware/express.js';
import { fastifyWebhook } from '../src/middleware/fastify.js';
import { koaWebhook } from '../src/middleware/koa.js';
import { verifyRequest, withWebhook } from '../src/middleware/web.js';

const secret = 'gh-secret';
const payload = JSON.stringify({ action: 'opened', number: 7 });
const signed = () => ({
  'content-type': 'application/json',
  ...signWebhook('github', { payload, secret }),
});

const listen = async (handler: Parameters<typeof createServer>[1]) => {
  const server: Server = createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { base: `http://127.0.0.1:${port}`, close: () => server.close() };
};

const post = (url: string, body: string, headers: Record<string, string>) =>
  fetch(url, { method: 'POST', body, headers });

describe('express', () => {
  const setup = async (configure: (app: express.Express) => void) => {
    const app = express();
    configure(app);
    return listen(app);
  };

  const handler = (req: express.Request, res: express.Response) => {
    res.json({
      body: req.body,
      raw: (req as { webhook?: { rawBody: Buffer } }).webhook?.rawBody.toString(),
    });
  };

  it('reads the raw body itself and parses json for the handler', async () => {
    const { base, close } = await setup((app) =>
      app.post('/hook', expressWebhook('github', { secret }), handler),
    );
    const res = await post(`${base}/hook`, payload, signed());
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ body: JSON.parse(payload), raw: payload });
    close();
  });

  it('rejects a bad signature with 400', async () => {
    const { base, close } = await setup((app) =>
      app.post('/hook', expressWebhook('github', { secret }), handler),
    );
    const res = await post(`${base}/hook`, `${payload} `, signed());
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid_signature' });
    close();
  });

  it('works after express.raw()', async () => {
    const { base, close } = await setup((app) =>
      app.post(
        '/hook',
        express.raw({ type: '*/*' }),
        expressWebhook('github', { secret }),
        handler,
      ),
    );
    const res = await post(`${base}/hook`, payload, signed());
    expect(await res.json()).toEqual({ body: JSON.parse(payload), raw: payload });
    close();
  });

  it('works with a rawBody captured by express.json({ verify })', async () => {
    const { base, close } = await setup((app) => {
      app.use(
        express.json({
          verify: (req, _res, buf) => {
            (req as unknown as { rawBody: Buffer }).rawBody = buf;
          },
        }),
      );
      app.post('/hook', expressWebhook('github', { secret }), handler);
    });
    const res = await post(`${base}/hook`, payload, signed());
    expect(res.status).toBe(200);
    expect((await res.json()).body).toEqual(JSON.parse(payload));
    close();
  });

  it('explains when express.json() already consumed the body', async () => {
    const { base, close } = await setup((app) => {
      app.use(express.json());
      app.post('/hook', expressWebhook('github', { secret }), handler);
    });
    const res = await post(`${base}/hook`, payload, signed());
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid_payload' });
    close();
  });

  it('enforces the body limit', async () => {
    const { base, close } = await setup((app) =>
      app.post('/hook', expressWebhook('github', { secret, limit: 10 }), handler),
    );
    const res = await post(`${base}/hook`, payload, signed());
    expect(res.status).toBe(413);
    close();
  });

  it('enforces the body limit on chunked bodies', async () => {
    const { base, close } = await setup((app) =>
      app.post('/hook', expressWebhook('github', { secret, limit: 10 }), handler),
    );
    const { request } = await import('node:http');
    const status = await new Promise<number | undefined>((resolve, reject) => {
      const req = request(
        `${base}/hook`,
        { method: 'POST', headers: signed() },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        },
      );
      req.on('error', reject);
      req.write(payload.slice(0, 20));
      req.end(payload.slice(20));
    });
    expect(status).toBe(413);
    close();
  });

  it('calls onError', async () => {
    const { base, close } = await setup((app) =>
      app.post(
        '/hook',
        expressWebhook('github', {
          secret,
          onError: (err, _req, res) => {
            res.statusCode = 401;
            res.end(err.code);
          },
        }),
        handler,
      ),
    );
    const res = await post(`${base}/hook`, payload, {
      'x-hub-signature-256': 'sha256=00',
    });
    expect(res.status).toBe(401);
    expect(await res.text()).toBe('invalid_signature');
    close();
  });

  it('builds the url for url-signing providers', async () => {
    const { base, close } = await setup((app) =>
      app.post('/sms', expressWebhook('twilio', { secret: 'tw' }), (req, res) =>
        res.json(req.body),
      ),
    );
    const body = 'From=%2B123&Body=hi';
    const headers = signWebhook('twilio', {
      payload: body,
      secret: 'tw',
      url: `${base}/sms?x=1`,
    });
    const res = await post(`${base}/sms?x=1`, body, {
      ...headers,
      'content-type': 'application/x-www-form-urlencoded',
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toBe(body);
    close();
  });
});

describe('koa', () => {
  const setup = async (options = {}) => {
    const app = new Koa();
    app.use(koaWebhook('github', { secret, ...options }));
    app.use((ctx) => {
      ctx.body = {
        body: (ctx.request as unknown as { body: unknown }).body,
        raw: (ctx.state.webhook as { rawBody: Buffer }).rawBody.toString(),
      };
    });
    return listen(app.callback());
  };

  it('verifies and exposes the parsed body', async () => {
    const { base, close } = await setup();
    const res = await post(`${base}/hook`, payload, signed());
    expect(await res.json()).toEqual({ body: JSON.parse(payload), raw: payload });
    close();
  });

  it('rejects a bad signature', async () => {
    const { base, close } = await setup();
    const res = await post(`${base}/hook`, `${payload} `, signed());
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid_signature' });
    close();
  });

  it('uses a rawBody from a body parser', async () => {
    const app = new Koa();
    app.use(async (ctx, next) => {
      const chunks: Buffer[] = [];
      for await (const chunk of ctx.req) chunks.push(chunk as Buffer);
      const raw = Buffer.concat(chunks).toString();
      Object.assign(ctx.request, { rawBody: raw, body: JSON.parse(raw) });
      await next();
    });
    app.use(koaWebhook('github', { secret }));
    app.use((ctx) => {
      ctx.body = (ctx.request as unknown as { body: unknown }).body;
    });
    const { base, close } = await listen(app.callback());
    const res = await post(`${base}/hook`, payload, signed());
    expect(await res.json()).toEqual(JSON.parse(payload));
    close();
  });

  it('calls onError and enforces the limit', async () => {
    const { base, close } = await setup({
      limit: 10,
      onError: (err: { code: string }, ctx: { status: number; body: unknown }) => {
        ctx.status = 422;
        ctx.body = err.code;
      },
    });
    const res = await post(`${base}/hook`, payload, signed());
    expect(res.status).toBe(422);
    expect(await res.text()).toBe('payload_too_large');
    close();
  });
});

describe('fastify', () => {
  const start = async (options = {}) => {
    const app = Fastify();
    app.register(async (scope) => {
      await scope.register(
        fastifyWebhook('github', { secret, ...options }) as never,
      );
      scope.post('/hook', async (req) => ({
        body: req.body,
        raw: (
          req as unknown as { webhook: { rawBody: Buffer } }
        ).webhook.rawBody.toString(),
      }));
    });
    app.post('/other', async (req) => req.body);
    const base = await app.listen({ port: 0, host: '127.0.0.1' });
    return { base, close: () => app.close() };
  };

  it('verifies and still parses json', async () => {
    const { base, close } = await start();
    const res = await post(`${base}/hook`, payload, signed());
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ body: JSON.parse(payload), raw: payload });
    await close();
  });

  it('rejects a bad signature', async () => {
    const { base, close } = await start();
    const res = await post(`${base}/hook`, `${payload} `, signed());
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'invalid_signature' });
    await close();
  });

  it('leaves routes outside the scope alone', async () => {
    const { base, close } = await start();
    const res = await post(`${base}/other`, payload, {
      'content-type': 'application/json',
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual(JSON.parse(payload));
    await close();
  });

  it('calls onError', async () => {
    const { base, close } = await start({
      onError: (
        err: { code: string },
        _req: unknown,
        reply: { code(n: number): { send(p: unknown): unknown } },
      ) => reply.code(401).send({ nope: err.code }),
    });
    const res = await post(`${base}/hook`, payload, {
      'content-type': 'application/json',
    });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ nope: 'missing_header' });
    await close();
  });

  it('enforces the body limit', async () => {
    const { base, close } = await start({ limit: 10 });
    const res = await post(`${base}/hook`, payload, signed());
    expect(res.status).toBe(413);
    await close();
  });
});

describe('web Request', () => {
  const request = (body: string, headers: Record<string, string>) =>
    new Request('https://app.example/api/hook', { method: 'POST', body, headers });

  it('returns the verified body', async () => {
    const verified = await verifyRequest('github', request(payload, signed()), {
      secret,
    });
    expect(verified.text).toBe(payload);
    expect(verified.json()).toEqual(JSON.parse(payload));
  });

  it('throws on a bad signature', async () => {
    await expect(
      verifyRequest('github', request(`${payload} `, signed()), { secret }),
    ).rejects.toMatchObject({
      code: 'invalid_signature',
    });
  });

  it('enforces the body limit', async () => {
    await expect(
      verifyRequest('github', request(payload, signed()), { secret, limit: 10 }),
    ).rejects.toMatchObject({
      code: 'payload_too_large',
    });
  });

  it('uses the request url for url-signing providers', async () => {
    const headers = signWebhook('square', {
      payload,
      secret,
      url: 'https://app.example/api/hook',
    });
    await expect(
      verifyRequest('square', request(payload, headers), { secret }),
    ).resolves.toBeDefined();
  });

  it('withWebhook runs the handler only for verified requests', async () => {
    const route = withWebhook('github', { secret }, async ({ json }) =>
      Response.json({ got: json() }),
    );
    const ok = await route(request(payload, signed()));
    expect(await ok.json()).toEqual({ got: JSON.parse(payload) });
    const bad = await route(request(`${payload} `, signed()));
    expect(bad.status).toBe(400);
    expect(await bad.json()).toEqual({ error: 'invalid_signature' });
  });
});
