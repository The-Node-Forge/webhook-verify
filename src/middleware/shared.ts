import type { IncomingMessage } from 'node:http';

import { WebhookVerificationError } from '../errors.js';
import type { Provider, VerifyOptions } from '../types.js';
import type { ProviderName } from '../verify.js';

export const DEFAULT_LIMIT = 1024 * 1024;

export interface MiddlewareOptions extends Omit<
  VerifyOptions,
  'payload' | 'headers' | 'url'
> {
  /** Max body size in bytes when the middleware reads the body itself. Defaults to 1 MB. */
  limit?: number;
}

export type ProviderArg = ProviderName | Provider;

export const providerName = (provider: ProviderArg) =>
  typeof provider === 'string' ? provider : provider.name;

export const readStream = (
  stream: IncomingMessage,
  limit: number,
  provider: string,
) =>
  new Promise<Buffer>((resolve, reject) => {
    const tooLarge = () =>
      new WebhookVerificationError(
        'payload_too_large',
        provider,
        `body exceeds ${limit} bytes`,
      );
    if (Number(stream.headers['content-length'] ?? 0) > limit) {
      // drain without buffering so the 413 response can still be sent
      stream.resume();
      reject(tooLarge());
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    const onData = (chunk: Buffer) => {
      size += chunk.length;
      if (size <= limit) {
        chunks.push(chunk);
        return;
      }
      stream.off('data', onData);
      stream.resume();
      reject(tooLarge());
    };
    stream.on('data', onData);
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });

export const rawFrom = (value: unknown): Buffer | undefined => {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  if (typeof value === 'string') return Buffer.from(value, 'utf8');
  return undefined;
};

export const notRaw = (provider: string) =>
  new WebhookVerificationError(
    'invalid_payload',
    provider,
    'the request body was already parsed; mount the webhook middleware before body parsers or use a raw body parser',
  );

export const parseBody = (raw: Buffer, contentType: string | undefined): unknown => {
  const text = raw.toString('utf8');
  if (contentType?.includes('json')) {
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }
  return text;
};

export const errorStatus = (err: WebhookVerificationError) =>
  err.code === 'payload_too_large' ? 413 : 400;

export const readWebBody = async (
  request: Request,
  limit: number,
  provider: string,
): Promise<Buffer> => {
  const tooLarge = () =>
    new WebhookVerificationError(
      'payload_too_large',
      provider,
      `body exceeds ${limit} bytes`,
    );
  if (Number(request.headers.get('content-length') ?? 0) > limit) throw tooLarge();
  if (!request.body) return Buffer.alloc(0);
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = request.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      throw tooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
};
