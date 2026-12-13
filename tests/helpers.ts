import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';

export const ed25519 = () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  return { publicKeyHex: raw.toString('hex'), privateKey };
};

export const discordHeaders = (
  privateKey: KeyObject,
  body: string,
  timestamp: string,
) => ({
  'x-signature-ed25519': sign(
    null,
    Buffer.from(timestamp + body),
    privateKey,
  ).toString('hex'),
  'x-signature-timestamp': timestamp,
});

export const now = () => Math.floor(Date.now() / 1000);
