---
title: API Reference
description: Functions, options and error codes.
sidebar_position: 4
---

### `verifyWebhook(provider, options)`

Throws a `WebhookVerificationError` (with `code` and `provider`) when the request is
not valid.

### `isValidWebhook(provider, options)`

Same as `verifyWebhook` but returns a boolean.

### `signWebhook(provider, { payload, secret, timestamp?, id?, url?, params? })`

Returns the headers the provider would send. Not available for Discord.

### `createHmacProvider(config)` / `createStandardWebhooksProvider(name)`

Build providers for schemes that aren't built in.

### Middleware

| Import                                   | Export                           |
| ---------------------------------------- | -------------------------------- |
| `@the-node-forge/webhook-verify/express` | `expressWebhook(provider, opts)` |
| `@the-node-forge/webhook-verify/fastify` | `fastifyWebhook(provider, opts)` |
| `@the-node-forge/webhook-verify/koa`     | `koaWebhook(provider, opts)`     |
| `@the-node-forge/webhook-verify/web`     | `verifyRequest`, `withWebhook`   |

Middleware options: everything in `verifyWebhook` options except `payload`/`headers`,
plus `limit` (bytes, default 1 MB), `url` and `onError`.

### Options

| Option      | Description                                   |
| ----------- | --------------------------------------------- |
| `payload`   | Raw body: `string`, `Buffer` or `Uint8Array`. |
| `headers`   | Plain object or `Headers`.                    |
| `secret`    | Secret, or array of secrets during rotation.  |
| `tolerance` | Seconds, or `false`. Defaults per provider.   |
| `url`       | Full request URL for Twilio and Square.       |
| `params`    | Twilio form params.                           |
| `now`       | Current unix time in seconds, for tests.      |

### Error codes

`missing_header`, `malformed_header`, `invalid_signature`, `timestamp_out_of_range`,
`invalid_payload`, `payload_too_large`, `missing_secret`, `missing_url`,
`unknown_provider`.
