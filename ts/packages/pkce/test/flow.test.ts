import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Jwk } from '@vocteams/centarisone-core';
import { LoginAttempt, PkceClient, PkceError, type PkceHttp } from '../src/flow.js';

const ISSUER = 'https://auth.example.com';

function base64url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function mintIdToken(claims: Record<string, unknown>, kid: string): { token: string; jwk: Jwk } {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const header = { alg: 'RS256', kid, typ: 'JWT' };
  const h = base64url(Buffer.from(JSON.stringify(header)));
  const p = base64url(Buffer.from(JSON.stringify(claims)));
  const signingInput = `${h}.${p}`;
  const signature = sign('RSA-SHA256', Buffer.from(signingInput), privateKey);
  const token = `${signingInput}.${base64url(signature)}`;
  const jwk = publicKey.export({ format: 'jwk' }) as { n: string; e: string };
  return { token, jwk: { kid, kty: 'RSA', alg: 'RS256', n: jwk.n, e: jwk.e } };
}

/** A fake `PkceHttp` serving a fixed discovery doc + JWKS + token response — never a network
 * call. Records every URL asked for, so a test can assert the token endpoint was *not* called
 * on a state mismatch. */
class FakeHttp implements PkceHttp {
  calls: string[] = [];
  tokenResponseBody: string;

  constructor(
    private jwksJson: string,
    tokenResponseBody: string,
  ) {
    this.tokenResponseBody = tokenResponseBody;
  }

  async get(url: string): Promise<{ status: number; body: string }> {
    this.calls.push(url);
    if (url.endsWith('/.well-known/openid-configuration')) {
      return {
        status: 200,
        body: JSON.stringify({
          issuer: ISSUER,
          authorization_endpoint: `${ISSUER}/oauth/v2/authorize`,
          token_endpoint: `${ISSUER}/oauth/v2/token`,
          jwks_uri: `${ISSUER}/oauth/v2/keys`,
        }),
      };
    }
    return { status: 200, body: this.jwksJson };
  }

  async postForm(url: string): Promise<{ status: number; body: string }> {
    this.calls.push(url);
    return { status: 200, body: this.tokenResponseBody };
  }
}

function fakeHttpWithIdToken(nonce: string): { http: FakeHttp; idToken: string } {
  const { token, jwk } = mintIdToken(
    {
      iss: ISSUER,
      sub: 'usr_01',
      aud: 'app_01',
      exp: 9_999_999_999,
      iat: 1_000_000_000,
      nonce,
    },
    'pkce-test-1',
  );
  const jwksJson = JSON.stringify({ keys: [jwk] });
  const tokenResp = JSON.stringify({
    access_token: 'at_abc',
    refresh_token: 'rt_abc',
    id_token: token,
    expires_in: 900,
  });
  return { http: new FakeHttp(jwksJson, tokenResp), idToken: token };
}

async function client(http: FakeHttp): Promise<PkceClient> {
  return PkceClient.create(ISSUER, 'app_01', http);
}

describe('PkceClient.beginLogin (spec/pkce/pkce-flow.md)', () => {
  it('rejects the literal hostname localhost', async () => {
    const { http } = fakeHttpWithIdToken('whatever');
    const c = await client(http);
    expect(() => c.beginLogin('http://localhost:0/callback', ['openid'])).toThrow(PkceError);
    try {
      c.beginLogin('http://localhost:0/callback', ['openid']);
    } catch (err) {
      expect((err as PkceError).kind).toBe('localhost_redirect');
    }
  });

  it('rejects a fully remote redirect_uri', async () => {
    const { http } = fakeHttpWithIdToken('whatever');
    const c = await client(http);
    try {
      c.beginLogin('https://attacker.example.com/callback', ['openid']);
      expect.unreachable();
    } catch (err) {
      expect((err as PkceError).kind).toBe('non_loopback_redirect');
    }
  });

  it('rejects https on loopback', async () => {
    const { http } = fakeHttpWithIdToken('whatever');
    const c = await client(http);
    try {
      c.beginLogin('https://127.0.0.1:0/callback', ['openid']);
      expect.unreachable();
    } catch (err) {
      expect((err as PkceError).kind).toBe('non_loopback_redirect');
    }
  });

  interface RedirectUriCase {
    name: string;
    redirect_uri: string;
    allowed: boolean;
  }

  it('matches spec/pkce/testcases/begin-login-redirect-uri.json', async () => {
    const fixturePath = fileURLToPath(
      new URL('../../../../spec/pkce/testcases/begin-login-redirect-uri.json', import.meta.url),
    );
    const cases: RedirectUriCase[] = JSON.parse(readFileSync(fixturePath, 'utf-8'));
    expect(cases.length).toBeGreaterThan(0);

    const { http } = fakeHttpWithIdToken('whatever');
    const c = await client(http);
    for (const testCase of cases) {
      let ok = true;
      try {
        c.beginLogin(testCase.redirect_uri, ['openid']);
      } catch {
        ok = false;
      }
      expect(ok, `case ${testCase.name}`).toBe(testCase.allowed);
    }
  });

  it('builds a loopback-IP authorize URL with S256', async () => {
    const { http } = fakeHttpWithIdToken('whatever');
    const c = await client(http);
    const attempt = c.beginLogin('http://127.0.0.1:54321/callback', ['openid', 'email']);
    expect(attempt.authorizeUrl).toContain('code_challenge_method=S256');
    expect(attempt.authorizeUrl).toContain('response_type=code');
    expect(attempt.codeVerifier).toHaveLength(64);
  });
});

describe('PkceClient.exchangeCode (spec/pkce/pkce-flow.md)', () => {
  it('rejects a state mismatch before any token-endpoint call', async () => {
    const { http } = fakeHttpWithIdToken('whatever');
    const c = await client(http);
    const attempt = c.beginLogin('http://127.0.0.1:0/callback', ['openid']);

    try {
      await c.exchangeCode(attempt, 'some-code', 'not-the-right-state');
      expect.unreachable();
    } catch (err) {
      expect((err as PkceError).kind).toBe('state_mismatch');
    }

    expect(http.calls.some((u) => u.endsWith('/oauth/v2/token'))).toBe(false);
  });

  it('succeeds when state and nonce both match', async () => {
    const noncePlaceholder = 'placeholder';
    const { http } = fakeHttpWithIdToken(noncePlaceholder);
    const c = await client(http);
    const attempt = c.beginLogin('http://127.0.0.1:0/callback', ['openid']);
    // The fixture's id_token was minted with a fixed nonce; force the attempt to match it so
    // this test exercises the real verification path end to end — mirrors the Rust test.
    const forcedAttempt = new LoginAttempt({
      authorizeUrl: attempt.authorizeUrl,
      redirectUri: attempt.redirectUri,
      state: attempt.state,
      nonce: noncePlaceholder,
      codeVerifier: attempt.codeVerifier,
    });

    const tokens = await c.exchangeCode(forcedAttempt, 'some-code', forcedAttempt.state);
    expect(tokens.accessToken).toBe('at_abc');
  });

  it('rejects a nonce mismatch', async () => {
    const { http } = fakeHttpWithIdToken('a-different-nonce-than-the-attempt-has');
    const c = await client(http);
    const attempt = c.beginLogin('http://127.0.0.1:0/callback', ['openid']);

    try {
      await c.exchangeCode(attempt, 'some-code', attempt.state);
      expect.unreachable();
    } catch (err) {
      expect((err as PkceError).kind).toBe('nonce_mismatch');
    }
  });

  interface SpecCase {
    name: string;
    attempt_state: string;
    returned_state: string;
    expect_outcome: 'proceeds' | 'state_mismatch';
  }

  it('matches spec/pkce/testcases/pkce-flow.json state-check cases', async () => {
    const fixturePath = fileURLToPath(
      new URL('../../../../spec/pkce/testcases/pkce-flow.json', import.meta.url),
    );
    const cases: SpecCase[] = JSON.parse(readFileSync(fixturePath, 'utf-8'));
    expect(cases.length).toBeGreaterThan(0);

    for (const testCase of cases) {
      // Fresh client/http per case so each case's call log (used to prove the state check runs
      // before any network call) can't be polluted by an earlier case.
      const { http } = fakeHttpWithIdToken('whatever');
      const c = await client(http);
      const attempt = new LoginAttempt({
        authorizeUrl: 'http://example.invalid/authorize',
        redirectUri: 'http://127.0.0.1:0/callback',
        state: testCase.attempt_state,
        nonce: 'whatever',
        codeVerifier: 'x'.repeat(64),
      });

      let caught: unknown;
      try {
        await c.exchangeCode(attempt, 'some-code', testCase.returned_state);
      } catch (err) {
        caught = err;
      }
      const tokenEndpointCalls = http.calls.filter((u) => u.endsWith('/oauth/v2/token')).length;

      if (testCase.expect_outcome === 'state_mismatch') {
        expect(caught, `case ${testCase.name}`).toBeInstanceOf(PkceError);
        expect((caught as PkceError).kind, `case ${testCase.name}`).toBe('state_mismatch');
        expect(tokenEndpointCalls, `case ${testCase.name}: token endpoint must not be called`).toBe(
          0,
        );
      } else {
        // "proceeds" only asserts the state check itself didn't reject and the token endpoint
        // was reached — a later stage (e.g. nonce verification) failing is covered by the
        // dedicated nonce-mismatch test above, not this fixture.
        if (caught instanceof PkceError) {
          expect(caught.kind, `case ${testCase.name}`).not.toBe('state_mismatch');
        }
        expect(
          tokenEndpointCalls,
          `case ${testCase.name}: token endpoint should have been called`,
        ).toBeGreaterThan(0);
      }
    }
  });
});
