import { createPublicKey, verify, type KeyObject } from 'node:crypto';

import type { Provider, VerifyContext, VerifyOptions } from '../types.js';

// der header for a raw 32-byte ed25519 public key
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HEX = /^[0-9a-f]+$/i;
const PUBLIC_KEY_HEX_LENGTH = 64;
const SIGNATURE_HEX_LENGTH = 128;

const keys = new Map<string, KeyObject>();
const publicKey = (hex: string): KeyObject | undefined => {
  if (hex.length !== PUBLIC_KEY_HEX_LENGTH || !HEX.test(hex)) return undefined;
  let key = keys.get(hex);
  if (!key) {
    key = createPublicKey({
      key: Buffer.concat([SPKI_PREFIX, Buffer.from(hex, 'hex')]),
      format: 'der',
      type: 'spki',
    });
    keys.set(hex, key);
  }
  return key;
};

/** Discord interactions: Ed25519 over `timestamp + body`, checked with the app's public key. */
export const discord: Provider = {
  name: 'discord',
  verify(_options: VerifyOptions, ctx: VerifyContext) {
    const signature = ctx.header('x-signature-ed25519');
    const timestamp = ctx.header('x-signature-timestamp');
    if (signature === undefined)
      ctx.fail('missing_header', 'missing x-signature-ed25519 header');
    if (timestamp === undefined)
      ctx.fail('missing_header', 'missing x-signature-timestamp header');
    if (signature.length !== SIGNATURE_HEX_LENGTH || !HEX.test(signature)) {
      ctx.fail(
        'malformed_header',
        'x-signature-ed25519 should be 128 hex characters',
      );
    }
    const message = Buffer.concat([Buffer.from(timestamp), ctx.body]);
    const sig = Buffer.from(signature, 'hex');
    const keyObjects = ctx.secrets.map(publicKey);
    if (keyObjects.every((k) => k === undefined)) {
      ctx.fail('missing_secret', 'secret should be the 64 character hex public key');
    }
    const ok = keyObjects.some(
      (key) => key !== undefined && verify(null, message, key, sig),
    );
    if (!ok) ctx.fail('invalid_signature', 'signature does not match');
    ctx.checkTimestamp(Number(timestamp), false);
  },
};
