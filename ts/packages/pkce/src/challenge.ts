/** PKCE S256 challenge derivation, RFC 7636 §4.1-4.2. Contract: `spec/pkce/pkce-challenge.md`. */

import { createHash, randomBytes } from 'node:crypto';

const VERIFIER_CHARS =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';

function base64url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** A fresh, CSPRNG-generated `code_verifier` of `len` characters (RFC 7636 §4.1: 43-128).
 * Throws `RangeError` if `len` is outside that range — a caller asking for an out-of-spec
 * length is a bug, not a runtime condition to recover from. */
export function generateCodeVerifier(len = 64): string {
  if (len < 43 || len > 128) {
    throw new RangeError(`code_verifier length must be 43-128, got ${len}`);
  }
  const bytes = randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i += 1) {
    const byte = bytes[i] ?? 0;
    out += VERIFIER_CHARS[byte % VERIFIER_CHARS.length];
  }
  return out;
}

/** `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`, no padding. */
export function codeChallengeS256(codeVerifier: string): string {
  const digest = createHash('sha256').update(codeVerifier, 'ascii').digest();
  return base64url(digest);
}

/** A CSPRNG-generated opaque string for `state`/`nonce`: URL-safe, no padding, 32 random bytes
 * (256 bits) — far more entropy than needed, but cheap and simple to get right once. */
export function generateOpaqueToken(): string {
  return base64url(randomBytes(32));
}
