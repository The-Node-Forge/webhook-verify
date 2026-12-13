export type Payload = string | Uint8Array;

export type HeadersLike =
  | { get(name: string): string | null }
  | Record<string, string | string[] | undefined>;

export interface VerifyOptions {
  /** The raw request body, exactly as received. Parsed JSON can't be verified. */
  payload: Payload;
  headers: HeadersLike;
  /** Signing secret, or several during rotation. For Discord, the application public key (hex). */
  secret: string | string[];
  /** Max age of the signed timestamp in seconds, or `false` to skip the check. Defaults per provider. */
  tolerance?: number | false;
  /** Full request URL, required by Twilio and Square. */
  url?: string;
  /** Form parameters for Twilio. Parsed from a form-encoded payload when omitted. */
  params?: Record<string, string | string[]>;
  /** Current time in seconds, for tests. */
  now?: number;
}

export interface SignOptions {
  payload: Payload;
  secret: string;
  /** Unix seconds. Defaults to now. */
  timestamp?: number;
  /** Message id for providers that sign one (Standard Webhooks, Twitch). */
  id?: string;
  /** Request URL, required by Twilio and Square. */
  url?: string;
  params?: Record<string, string | string[]>;
}

export interface Provider {
  name: string;
  verify(options: VerifyOptions, ctx: VerifyContext): void;
  sign?(options: SignOptions): Record<string, string>;
}

export interface VerifyContext {
  body: Buffer;
  secrets: string[];
  header(name: string): string | undefined;
  checkTimestamp(seconds: number, defaultTolerance: number | false): void;
  fail(code: import('./errors.js').VerificationErrorCode, message: string): never;
}
