/** The pure, network-free half of token checking: does a compact JWT's signature verify under
 * RS256 against a JWK Set? Contract: `spec/core/jwt-verify.md`. No claim (`exp`, `iss`, `typ`,
 * ...) is checked here — that's a caller's business rule (see `@vocteams/centarisone-verify`
 * and `@vocteams/centarisone-pkce`).
 *
 * Uses `jose` (a dependency-free JOSE library, Node/WebCrypto-backed) pinned to RS256 only:
 * `alg` is checked against `RS256` before anything else touches the key, so a token signed
 * `none` or HS256 (algorithm confusion) is rejected before any crypto runs. */

import { compactVerify, decodeProtectedHeader, importJWK } from 'jose';
import type { Jwk, JwkSet } from './jwks.js';

export type JwtOutcome =
  | { outcome: 'ok'; kid: string; typ: string | undefined; claims: Record<string, unknown> }
  | { outcome: 'unknown_kid' }
  | { outcome: 'unsupported_alg' }
  | { outcome: 'bad_signature' }
  | { outcome: 'malformed' };

/** Reads the `kid` out of a token's header without checking anything else. Returns `undefined`
 * for a malformed token or a header with no `kid`. */
export function headerKid(token: string): string | undefined {
  try {
    const header = decodeProtectedHeader(token);
    return typeof header.kid === 'string' ? header.kid : undefined;
  } catch {
    return undefined;
  }
}

function findKid(set: JwkSet, kid: string): Jwk | undefined {
  return set.keys.find((k) => k.kid === kid);
}

export async function verifySignature(jwks: JwkSet, token: string): Promise<JwtOutcome> {
  let header;
  try {
    header = decodeProtectedHeader(token);
  } catch {
    return { outcome: 'malformed' };
  }

  if (header.alg !== 'RS256') {
    return { outcome: 'unsupported_alg' };
  }

  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  if (!kid) return { outcome: 'unknown_kid' };

  const jwk = findKid(jwks, kid);
  if (!jwk) return { outcome: 'unknown_kid' };

  let key;
  try {
    key = await importJWK({ kty: jwk.kty, n: jwk.n, e: jwk.e, alg: 'RS256' }, 'RS256');
  } catch {
    return { outcome: 'malformed' };
  }

  let payloadBytes: Uint8Array;
  try {
    const result = await compactVerify(token, key);
    payloadBytes = result.payload;
  } catch {
    return { outcome: 'bad_signature' };
  }

  let claims: unknown;
  try {
    claims = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    return { outcome: 'malformed' };
  }
  if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) {
    return { outcome: 'malformed' };
  }

  return {
    outcome: 'ok',
    kid,
    typ: typeof header.typ === 'string' ? header.typ : undefined,
    claims: claims as Record<string, unknown>,
  };
}
