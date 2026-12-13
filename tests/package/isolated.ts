import {
  isValidWebhook,
  signWebhook,
  verifyWebhook,
  WebhookVerificationError,
  type VerifyOptions,
} from '@the-node-forge/webhook-verify';
import { expressWebhook } from '@the-node-forge/webhook-verify/express';
import { fastifyWebhook } from '@the-node-forge/webhook-verify/fastify';
import { koaWebhook } from '@the-node-forge/webhook-verify/koa';
import { verifyRequest, withWebhook } from '@the-node-forge/webhook-verify/web';

const options: VerifyOptions = { payload: '{}', headers: {}, secret: 's' };
const valid: boolean = isValidWebhook('stripe', options);
const headers: Record<string, string> = signWebhook('github', {
  payload: '{}',
  secret: 's',
});
try {
  verifyWebhook('github', { ...options, headers });
} catch (err) {
  if (err instanceof WebhookVerificationError) console.log(err.code, err.provider);
}

export const middleware = [
  expressWebhook('stripe', { secret: 's' }),
  fastifyWebhook('github', { secret: 's' }),
  koaWebhook('slack', { secret: 's' }),
  withWebhook('svix', { secret: 's' }, async () => new Response('ok')),
  verifyRequest,
];
export default valid;
