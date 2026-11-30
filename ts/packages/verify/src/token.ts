/** Verifying a centarisone access token. Contract: `spec/verify/access-token.md`. */

import {
  CachedJwks,
  DiscoveryError,
  type Jwk,
  type JwkSet,
  headerKid,
  parseDiscovery,
  verifySignature,
} from '@vocteams/centarisone-core';
import type { AccessClaims } from './claims.js';

export type { AccessClaims };

/** RFC 9068: a centarisone access token's JWT header `typ`. */
const ACCESS_TOKEN_TYP = 'at+jwt';

/** A JWKS cache's bounded TTL (`CONSTRAINTS.md`: "JWKS is cached with a bounded TTL"). 5
 * minutes matches centarisone's own documented client-side cache. */
const JWKS_CACHE_TTL_SECS = 300;

export type RejectReason =
  | 'signature'
  | 'wrong_typ'
  | 'wrong_issuer'
  | 'wrong_audience'
  | 'expired';

export class VerifyRejectedError extends Error {
  constructor(public readonly reason: RejectReason) {
    super(`token rejected: ${reason}`);
    this.name = 'VerifyRejectedError';
  }
}

function toAccessClaims(claims: Record<string, unknown>): AccessClaims {
  const result: AccessClaims = {
    iss: claims.iss as string,
    sub: claims.sub as string,
    aud: claims.aud as string,
    exp: claims.exp as number,
    iat: claims.iat as number,
    jti: claims.jti as string,
    client_id: claims.client_id as string,
    scope: claims.scope as string,
    sid: claims.sid as string,
    roles: (claims.roles as string[] | undefined) ?? [],
    permissions: (claims.permissions as string[] | undefined) ?? [],
  };
  if (typeof claims.email === 'string') result.email = claims.email;
  if (typeof claims.name === 'string') result.name = claims.name;
  if (typeof claims.org_id === 'string') result.org_id = claims.org_id;
  return result;
}

/** The pure rule, independent of fetching: given a JWK Set that already contains the right key
 * (or doesn't), does this token verify as a centarisone access token right now, for
 * `expectedAudience` (the consuming product's project id)? Throws `VerifyRejectedError`
 * otherwise. Order matters and mirrors `spec/verify/access-token.md`: signature, then `typ`,
 * then `iss`, then `aud`, then `exp`. */
export async function verifyWithJwks(
  token: string,
  jwks: JwkSet,
  configuredIssuer: string,
  expectedAudience: string,
  nowSecs: number,
): Promise<AccessClaims> {
  const outcome = await verifySignature(jwks, token);
  if (outcome.outcome !== 'ok') {
    throw new VerifyRejectedError('signature');
  }

  if (outcome.typ !== ACCESS_TOKEN_TYP) {
    throw new VerifyRejectedError('wrong_typ');
  }

  const accessClaims = toAccessClaims(outcome.claims);

  if (accessClaims.iss !== configuredIssuer) {
    throw new VerifyRejectedError('wrong_issuer');
  }
  if (accessClaims.aud !== expectedAudience) {
    throw new VerifyRejectedError('wrong_audience');
  }
  if (accessClaims.exp <= nowSecs) {
    throw new VerifyRejectedError('expired');
  }

  return accessClaims;
}

/** A minimal synchronous-result HTTP GET, injected so `Verifier` never hardcodes a specific
 * HTTP client (`CLAUDE.md`: "framework glue stays behind a feature or a separate package"). */
export type FetchGet = (url: string) => Promise<{ status: number; body: string }>;

function checkStatus(url: string, status: number): void {
  if (status < 200 || status >= 300) {
    throw new Error(`http fetch of ${url} returned status ${status}`);
  }
}

/** Verifies centarisone access tokens against a live issuer: discovery runs once (in
 * `Verifier.create`), and the JWKS is cached (bounded TTL, refreshed once on an unknown `kid`). */
export class Verifier {
  private constructor(
    private readonly issuer: string,
    private readonly audience: string,
    private readonly jwksCache: CachedJwks,
  ) {}

  /** `issuerUrl` and `audience` (this product's centarisone project id) are the only
   * configuration needed — the authorize/token/JWKS endpoints all come from
   * `<issuerUrl>/.well-known/openid-configuration`, never hardcoded here. */
  static async create(issuerUrl: string, audience: string, get: FetchGet): Promise<Verifier> {
    const base = issuerUrl.replace(/\/+$/, '');
    const discoveryUrl = `${base}/.well-known/openid-configuration`;
    const resp = await get(discoveryUrl);
    checkStatus(discoveryUrl, resp.status);
    const discovery = parseDiscovery(JSON.parse(resp.body));

    // OIDC Discovery 1.0 §4.3: the document's `issuer` must equal the URL it was fetched from.
    if (discovery.issuer.replace(/\/+$/, '') !== base) {
      throw new DiscoveryError(
        `discovery issuer ${discovery.issuer} does not match the configured issuer ${base}`,
      );
    }

    const jwksUri = discovery.jwksUri;
    const cache = new CachedJwks(JWKS_CACHE_TTL_SECS, async () => {
      const jwksResp = await get(jwksUri);
      checkStatus(jwksUri, jwksResp.status);
      return JSON.parse(jwksResp.body) as JwkSet;
    });

    return new Verifier(discovery.issuer, audience, cache);
  }

  async verifyAccessToken(token: string): Promise<AccessClaims> {
    const kid = headerKid(token);
    if (!kid) throw new VerifyRejectedError('signature');

    let jwk: Jwk;
    try {
      jwk = await this.jwksCache.find(kid);
    } catch {
      throw new VerifyRejectedError('signature');
    }

    const now = Math.floor(Date.now() / 1000);
    return verifyWithJwks(token, { keys: [jwk] }, this.issuer, this.audience, now);
  }
}
