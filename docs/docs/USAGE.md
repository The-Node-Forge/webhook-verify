---
title: Usage
description: Examples for each framework.
sidebar_position: 3
---

### Verify directly

```ts
import { verifyWebhook } from '@the-node-forge/webhook-verify';

verifyWebhook('github', { payload: rawBody, headers: req.headers, secret });
```

Always pass the raw body, not parsed JSON.

### Express

```ts
import { expressWebhook } from '@the-node-forge/webhook-verify/express';

app.post('/webhooks/stripe', expressWebhook('stripe', { secret }), (req, res) => {
  res.sendStatus(200);
});
```

### Fastify

```ts
import { fastifyWebhook } from '@the-node-forge/webhook-verify/fastify';

app.register(async (scope) => {
  await scope.register(fastifyWebhook('github', { secret }));
  scope.post('/webhooks/github', async () => ({ ok: true }));
});
```

### Koa

```ts
import { koaWebhook } from '@the-node-forge/webhook-verify/koa';

router.post('/webhooks/slack', koaWebhook('slack', { secret }), (ctx) => {
  ctx.status = 200;
});
```

### Next.js / Web Request

```ts
import { withWebhook } from '@the-node-forge/webhook-verify/web';

export const POST = withWebhook('clerk', { secret }, async ({ json }) =>
  Response.json(json()),
);
```

### Tests

```ts
import { signWebhook } from '@the-node-forge/webhook-verify';

const headers = signWebhook('stripe', { payload, secret: 'whsec_test' });
```
