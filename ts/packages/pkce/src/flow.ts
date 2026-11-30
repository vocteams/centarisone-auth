/** The Authorization Code + PKCE state machine: `beginLogin` mints an attempt, `exchangeCode`
 * redeems it. Contract: `spec/pkce/pkce-flow.md`. Never logs a token, code, `state`, or
 * `code_verifier` — not even via a default `toString`/inspect, which is why `LoginAttempt` and
 * `TokenSet` keep those fields private and override both. */

import { timingSafeEqual } from 'node:crypto';
import {
  CachedJwks,
  DiscoveryError,
  type JwkSet,
  headerKid,
  parseDiscovery,
  verifySignature,
} from '@vocteams/centarisone-core';
import { codeChallengeS256, generateCodeVerifier, generateOpaqueToken } from './challenge.js';
import { isLiteralLocalhost, isLoopbackHttpUri } from './redirect.js';

/** A JWKS cache's bounded TTL — matches `@vocteams/centarisone-verify`'s same constant and
 * rationale (centarisone's own documented client-side cache). */
const JWKS_CACHE_TTL_SECS = 300;

export type PkceErrorKind =
  | 'localhost_redirect'
  | 'non_loopback_redirect'
  | 'state_mismatch'
  | 'nonce_mismatch'
  | 'missing_id_token'
  | 'id_token_invalid'
  | 'malformed_token_response';

export class PkceError extends Error {
  constructor(
    public readonly kind: PkceErrorKind,
    message: string,
  ) {
    super(message);
    this.name = 'PkceError';
  }
}

const INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');

/** One in-flight login. Hold this (and only this) between `beginLogin` and the matching
 * `exchangeCode` — it carries the `codeVerifier` and `nonce` the exchange needs, and the
 * `state`/`redirectUri` the caller must round-trip through the browser redirect unchanged.
 * `state`/`nonce`/`codeVerifier` are private and never appear in `toString()` or inspect
 * output. */
export class LoginAttempt {
  /** Open this in a browser to start the login. */
  readonly authorizeUrl: string;
  readonly redirectUri: string;
  #state: string;
  #nonce: string;
  #codeVerifier: string;

  constructor(opts: {
    authorizeUrl: string;
    redirectUri: string;
    state: string;
    nonce: string;
    codeVerifier: string;
  }) {
    this.authorizeUrl = opts.authorizeUrl;
    this.redirectUri = opts.redirectUri;
    this.#state = opts.state;
    this.#nonce = opts.nonce;
    this.#codeVerifier = opts.codeVerifier;
  }

  get state(): string {
    return this.#state;
  }

  get nonce(): string {
    return this.#nonce;
  }

  get codeVerifier(): string {
    return this.#codeVerifier;
  }

  toString(): string {
    return '[LoginAttempt]';
  }

  [INSPECT_CUSTOM](): string {
    return '[LoginAttempt]';
  }
}

export class TokenSet {
  readonly expiresIn: number;
  #accessToken: string;
  #refreshToken: string | undefined;
  #idToken: string;

  constructor(opts: {
    accessToken: string;
    refreshToken?: string;
    idToken: string;
    expiresIn: number;
  }) {
    this.#accessToken = opts.accessToken;
    this.#refreshToken = opts.refreshToken;
    this.#idToken = opts.idToken;
    this.expiresIn = opts.expiresIn;
  }

  get accessToken(): string {
    return this.#accessToken;
  }

  get refreshToken(): string | undefined {
    return this.#refreshToken;
  }

  get idToken(): string {
    return this.#idToken;
  }

  toString(): string {
    return '[TokenSet]';
  }

  [INSPECT_CUSTOM](): string {
    return '[TokenSet]';
  }
}

interface TokenResponseJson {
  access_token: string;
  refresh_token?: string;
  id_token?: string;
  expires_in: number;
}

/** A minimal injected HTTP surface: GET (discovery, JWKS) and form-encoded POST (the token
 * endpoint) — so this package never hardcodes a specific HTTP client. */
export interface PkceHttp {
  get(url: string): Promise<{ status: number; body: string }>;
  postForm(url: string, formBody: string): Promise<{ status: number; body: string }>;
}

function checkStatus(url: string, status: number): void {
  if (status < 200 || status >= 300) {
    throw new Error(`http fetch of ${url} returned status ${status}`);
  }
}

/** Constant-time equality for `state`/`nonce` comparisons — these are security-sensitive
 * secrets this package itself generated, so a timing side-channel on the comparison is worth
 * closing even though neither is logged or otherwise exposed. Differing lengths short-circuit
 * (the length of a CSPRNG-generated token is not itself a secret). */
function ctStrEq(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/** Authorization Code + PKCE S256 client for one centarisone issuer/client_id pair. Holds no
 * token itself. */
export class PkceClient {
  private constructor(
    private readonly clientId: string,
    private readonly authorizationEndpoint: string,
    private readonly tokenEndpoint: string,
    private readonly http: PkceHttp,
    private readonly jwksCache: CachedJwks,
  ) {}

  /** Discovery-driven: `issuerUrl` is the only endpoint configuration. Never hardcode
   * `/oauth/v2/keys` or similar — always read from
   * `<issuerUrl>/.well-known/openid-configuration`. */
  static async create(issuerUrl: string, clientId: string, http: PkceHttp): Promise<PkceClient> {
    const base = issuerUrl.replace(/\/+$/, '');
    const discoveryUrl = `${base}/.well-known/openid-configuration`;
    const resp = await http.get(discoveryUrl);
    checkStatus(discoveryUrl, resp.status);
    const discovery = parseDiscovery(JSON.parse(resp.body));

    // OIDC Discovery 1.0 §4.3: the document's `issuer` must equal the URL it was fetched from.
    if (discovery.issuer.replace(/\/+$/, '') !== base) {
      throw new DiscoveryError(
        `discovery issuer ${discovery.issuer} does not match the configured issuer ${base}`,
      );
    }

    const jwksUri = discovery.jwksUri;
    const jwksCache = new CachedJwks(JWKS_CACHE_TTL_SECS, async () => {
      const jwksResp = await http.get(jwksUri);
      checkStatus(jwksUri, jwksResp.status);
      return JSON.parse(jwksResp.body) as JwkSet;
    });

    return new PkceClient(
      clientId,
      discovery.authorizationEndpoint,
      discovery.tokenEndpoint,
      http,
      jwksCache,
    );
  }

  /** `redirectUri` must be a loopback URI using the literal IP (`127.0.0.1`/`::1`), never
   * `localhost` (`spec/pkce/redirect-uri.md`). Rejects outright, before building any URL,
   * unless that holds. */
  beginLogin(redirectUri: string, scopes: string[]): LoginAttempt {
    if (isLiteralLocalhost(redirectUri)) {
      throw new PkceError(
        'localhost_redirect',
        'redirect_uri uses the literal hostname localhost; use 127.0.0.1 or ::1 instead (RFC 8252 8.3)',
      );
    }
    if (!isLoopbackHttpUri(redirectUri)) {
      throw new PkceError(
        'non_loopback_redirect',
        'redirect_uri is not a loopback (127.0.0.1 or ::1) http URI',
      );
    }

    const state = generateOpaqueToken();
    const nonce = generateOpaqueToken();
    const codeVerifier = generateCodeVerifier(64);
    const codeChallenge = codeChallengeS256(codeVerifier);

    const url = new URL(this.authorizationEndpoint);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', this.clientId);
    url.searchParams.set('redirect_uri', redirectUri);
    url.searchParams.set('scope', scopes.join(' '));
    url.searchParams.set('state', state);
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('code_challenge', codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');

    return new LoginAttempt({
      authorizeUrl: url.toString(),
      redirectUri,
      state,
      nonce,
      codeVerifier,
    });
  }

  /** Rejects a `state` mismatch *before* any network call (`spec/pkce/pkce-flow.md`). */
  async exchangeCode(
    attempt: LoginAttempt,
    code: string,
    returnedState: string,
  ): Promise<TokenSet> {
    if (returnedState === '' || !ctStrEq(returnedState, attempt.state)) {
      throw new PkceError('state_mismatch', 'state does not match the one beginLogin generated');
    }

    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: attempt.redirectUri,
      code_verifier: attempt.codeVerifier,
      client_id: this.clientId,
    });
    const resp = await this.http.postForm(this.tokenEndpoint, form.toString());
    checkStatus(this.tokenEndpoint, resp.status);

    let tokenResp: TokenResponseJson;
    try {
      tokenResp = JSON.parse(resp.body) as TokenResponseJson;
    } catch {
      throw new PkceError(
        'malformed_token_response',
        'token endpoint response was not valid JSON',
      );
    }

    if (!tokenResp.id_token) {
      throw new PkceError('missing_id_token', 'token endpoint response had no id_token');
    }

    const nonceOk = await this.verifyIdTokenNonce(tokenResp.id_token, attempt.nonce);
    if (!nonceOk) {
      throw new PkceError(
        'nonce_mismatch',
        "id token's nonce does not match the one beginLogin generated",
      );
    }

    const tokenSetOpts: {
      accessToken: string;
      refreshToken?: string;
      idToken: string;
      expiresIn: number;
    } = {
      accessToken: tokenResp.access_token,
      idToken: tokenResp.id_token,
      expiresIn: tokenResp.expires_in,
    };
    if (tokenResp.refresh_token !== undefined) tokenSetOpts.refreshToken = tokenResp.refresh_token;
    return new TokenSet(tokenSetOpts);
  }

  private async verifyIdTokenNonce(idToken: string, expectedNonce: string): Promise<boolean> {
    const kid = headerKid(idToken);
    if (!kid) throw new PkceError('id_token_invalid', 'id token did not verify');

    let jwk;
    try {
      jwk = await this.jwksCache.find(kid);
    } catch {
      throw new PkceError('id_token_invalid', 'id token did not verify');
    }

    const outcome = await verifySignature({ keys: [jwk] }, idToken);
    if (outcome.outcome !== 'ok') {
      throw new PkceError('id_token_invalid', 'id token did not verify');
    }

    const nonceClaim = outcome.claims.nonce;
    return typeof nonceClaim === 'string' && ctStrEq(nonceClaim, expectedNonce);
  }
}
