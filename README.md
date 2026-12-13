<div align="center">

# webhook-verify

[![npm](https://img.shields.io/npm/v/@the-node-forge/webhook-verify.svg)](https://www.npmjs.com/package/@the-node-forge/webhook-verify)
[![CI](https://github.com/The-Node-Forge/webhook-verify/actions/workflows/ci.yaml/badge.svg)](https://github.com/The-Node-Forge/webhook-verify/actions/workflows/ci.yaml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

[Documentation](https://the-node-forge.github.io/webhook-verify/)

</div>

Verify webhook signatures from 17 providers with one API, without installing each
provider's SDK. Constant-time comparison, replay protection, secret rotation, and
middleware for Express, Fastify, Koa and Web `Request` (Next.js, Hono, Bun, Deno).

- **Zero dependencies**, ESM and CommonJS, full TypeScript types
- Tested against each provider's **published examples** and **official SDKs**
  (Stripe, Standard Webhooks, Twilio, Discord, Paddle, Slack)
- Clear error codes instead of a bare `false`

## Supported providers

| Provider                                  | Name                                           | Secret                      | Replay window |
| ----------------------------------------- | ---------------------------------------------- | --------------------------- | ------------- |
| Stripe                                    | `stripe`                                       | `whsec_...` endpoint secret | 5 min         |
| GitHub                                    | `github`                                       | webhook secret              | n/a           |
| Slack                                     | `slack`                                        | signing secret              | 5 min         |
| Shopify                                   | `shopify`                                      | app client secret           | n/a           |
| Twilio                                    | `twilio`                                       | auth token                  | n/a           |
| Discord interactions                      | `discord`                                      | application public key      | off           |
| Linear                                    | `linear`                                       | signing secret              | 1 min         |
| Paddle Billing                            | `paddle`                                       | `pdl_ntfset_...` secret     | 5 s           |
| Square                                    | `square`                                       | signature key               | n/a           |
| Twitch EventSub                           | `twitch`                                       | subscription secret         | 10 min        |
| Zoom                                      | `zoom`                                         | secret token                | 5 min         |
| Typeform                                  | `typeform`                                     | webhook secret              | n/a           |
| GitLab                                    | `gitlab`                                       | secret or signing token     | 5 min         |
| Standard Webhooks / Svix / Clerk / Resend | `standard-webhooks`, `svix`, `clerk`, `resend` | `whsec_...` secret          | 5 min         |

Any other Standard Webhooks sender works with
`createStandardWebhooksProvider('name')`, and any HMAC scheme with
`createHmacProvider`.

## Installation

```sh
npm install @the-node-forge/webhook-verify
```

Requires Node.js 22 or later.

## Usage

```ts
import {
  verifyWebhook,
  WebhookVerificationError,
} from '@the-node-forge/webhook-verify';

try {
  verifyWebhook('stripe', {
    payload: rawBody, // string or Buffer, exactly as received
    headers: req.headers, // plain object or a Headers instance
    secret: process.env.STRIPE_WEBHOOK_SECRET!,
  });
} catch (err) {
  if (err instanceof WebhookVerificationError) {
    console.warn(err.code); // 'invalid_signature', 'timestamp_out_of_range', ...
  }
}
```

`isValidWebhook()` takes the same arguments and returns `true` or `false`.

> **Use the raw body.** Signatures are computed over the exact bytes the provider
> sent. Re-serialized JSON (`JSON.stringify(req.body)`) usually won't match, so
> passing a parsed object fails with `invalid_payload`. The middleware below handles
> this for you.

### Options

| Option      | Description                                                                                  |
| ----------- | -------------------------------------------------------------------------------------------- |
| `payload`   | Raw body as a `string`, `Buffer` or `Uint8Array`.                                            |
| `headers`   | Request headers. Names are matched case-insensitively.                                       |
| `secret`    | Signing secret, or an array of secrets during rotation; any match passes.                    |
| `tolerance` | Max age of the signed timestamp in seconds, or `false` to skip. Defaults per provider above. |
| `url`       | Full request URL. Required by Twilio and Square.                                             |
| `params`    | Twilio form params. Parsed from a form-encoded payload when omitted.                         |
| `now`       | Current time in unix seconds, for tests.                                                     |

### Error codes

| Code                     | Meaning                                                       |
| ------------------------ | ------------------------------------------------------------- |
| `missing_header`         | A required signature, timestamp or id header is missing.      |
| `malformed_header`       | A header is present but can't be parsed.                      |
| `invalid_signature`      | The signature doesn't match the body and secret.              |
| `timestamp_out_of_range` | The signed timestamp is outside the tolerance (replay check). |
| `invalid_payload`        | The body isn't raw (e.g. it was already parsed as JSON).      |
| `payload_too_large`      | The body exceeded the middleware `limit`.                     |
| `missing_secret`         | No secret was given, or a Discord key isn't valid hex.        |
| `missing_url`            | Twilio or Square needs `url`.                                 |
| `unknown_provider`       | The provider name isn't recognised.                           |

The signature is always checked before the timestamp, so an attacker without the
secret only ever sees `invalid_signature`.

## Middleware

All middleware reads the raw body for you (limit 1 MB, configurable with `limit`),
responds `400 { "error": "<code>" }` on failure (`413` when too large), and accepts
an `onError` callback to customise that.

### Express

```ts
import { expressWebhook } from '@the-node-forge/webhook-verify/express';

app.post(
  '/webhooks/stripe',
  expressWebhook('stripe', { secret: process.env.STRIPE_WEBHOOK_SECRET! }),
  (req, res) => {
    const event = req.body; // parsed JSON
    res.sendStatus(200);
  },
);
```

Mount it before `express.json()`, or after `express.raw()`. It also picks up a
`req.rawBody` captured by `express.json({ verify })`.

### Fastify

```ts
import { fastifyWebhook } from '@the-node-forge/webhook-verify/fastify';

app.register(async (scope) => {
  await scope.register(
    fastifyWebhook('github', { secret: process.env.GITHUB_WEBHOOK_SECRET! }),
  );
  scope.post('/webhooks/github', async (request) => {
    const event = request.body; // still parsed
    return { ok: true };
  });
});
```

The plugin only changes body parsing inside the scope it's registered in.

### Koa

```ts
import { koaWebhook } from '@the-node-forge/webhook-verify/koa';

router.post('/webhooks/slack', koaWebhook('slack', { secret }), (ctx) => {
  const body = ctx.request.body;
  ctx.status = 200;
});
```

Works with or without `koa-bodyparser` (it uses `ctx.request.rawBody`).

### Next.js, Hono, Bun, Deno (Web `Request`)

```ts
import { withWebhook } from '@the-node-forge/webhook-verify/web';

// app/api/webhooks/clerk/route.ts
export const POST = withWebhook(
  'clerk',
  { secret: process.env.CLERK_WEBHOOK_SECRET! },
  async ({ json }) => {
    const event = json<{ type: string }>();
    return Response.json({ received: event.type });
  },
);
```

Or call `verifyRequest(provider, request, options)` yourself; it returns
`{ rawBody, text, json() }` and throws on failure.

### URLs behind a proxy

Twilio and Square sign the public URL. The middleware builds it from the request;
behind a proxy or load balancer pass
`url: (req) => 'https://example.com' + req.originalUrl`.

## Testing your handlers

`signWebhook` produces the headers a provider would send, so you can test without
real traffic:

```ts
import { signWebhook } from '@the-node-forge/webhook-verify';

const payload = JSON.stringify({ type: 'invoice.paid' });
const headers = signWebhook('stripe', { payload, secret: 'whsec_test' });
await fetch('http://localhost:3000/webhooks/stripe', {
  method: 'POST',
  body: payload,
  headers,
});
```

Discord uses Ed25519 key pairs, so it can only be verified, not signed.

## Custom providers

```ts
import { createHmacProvider, verifyWebhook } from '@the-node-forge/webhook-verify';

const acme = createHmacProvider({
  name: 'acme',
  signatureHeader: 'x-acme-signature',
  prefix: 'sha256=',
  encoding: 'hex',
  timestamp: { header: 'x-acme-timestamp', tolerance: 300 },
  content: ({ body, timestamp }) => [`${timestamp}.`, body],
});

verifyWebhook(acme, { payload, headers, secret });
```

## Provider notes

- **GitLab** accepts both the plain `X-Gitlab-Token` and the newer signing token
  (Standard Webhooks headers).
- **Svix** senders may use `svix-*` instead of `webhook-*` headers; both are read.
- **Twilio** JSON requests (`?bodySHA256=` in the URL) are supported, and the URL is
  tried with and without the port, matching Twilio's own SDK.
- **Linear** reads `Linear-Timestamp`, falling back to `webhookTimestamp` in the
  body.
- **Paddle**'s 5 second default follows Paddle's docs; raise `tolerance` if your
  clock drifts.

## License

MIT
