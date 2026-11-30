import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { JwkSet } from '@vocteams/centarisone-core';
import { type AccessClaims, type RejectReason, VerifyRejectedError, verifyWithJwks } from '../src/token.js';

interface Case {
  name: string;
  token: string;
  outcome: 'ok' | 'rejected';
  reason?: RejectReason;
  claims?: AccessClaims;
}

interface Fixture {
  configured_issuer: string;
  configured_audience: string;
  now: number;
  jwks: JwkSet;
  cases: Case[];
}

const fixturePath = fileURLToPath(
  new URL('../../../../spec/verify/testcases/access-token.json', import.meta.url),
);
const fixture: Fixture = JSON.parse(readFileSync(fixturePath, 'utf-8'));

describe('verifyWithJwks (spec/verify/access-token.md)', () => {
  it('has a non-empty fixture', () => {
    expect(fixture.cases.length).toBeGreaterThan(0);
  });

  for (const testCase of fixture.cases) {
    it(`case: ${testCase.name}`, async () => {
      if (testCase.outcome === 'ok') {
        const claims = await verifyWithJwks(
          testCase.token,
          fixture.jwks,
          fixture.configured_issuer,
          fixture.configured_audience,
          fixture.now,
        );
        expect(claims).toEqual(testCase.claims);
        return;
      }

      await expect(
        verifyWithJwks(
          testCase.token,
          fixture.jwks,
          fixture.configured_issuer,
          fixture.configured_audience,
          fixture.now,
        ),
      ).rejects.toSatisfy(
        (err: unknown) => err instanceof VerifyRejectedError && err.reason === testCase.reason,
      );
    });
  }
});
