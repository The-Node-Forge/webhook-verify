export type VerificationErrorCode =
  | 'missing_header'
  | 'malformed_header'
  | 'invalid_signature'
  | 'timestamp_out_of_range'
  | 'invalid_payload'
  | 'payload_too_large'
  | 'missing_secret'
  | 'missing_url'
  | 'unknown_provider';

export class WebhookVerificationError extends Error {
  readonly code: VerificationErrorCode;
  readonly provider: string;

  constructor(code: VerificationErrorCode, provider: string, message: string) {
    super(`${provider}: ${message}`);
    this.name = 'WebhookVerificationError';
    this.code = code;
    this.provider = provider;
  }
}
