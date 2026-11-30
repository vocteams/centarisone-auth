import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { verifySignature } from '../src/jwt.js';
import type { JwkSet } from '../src/jwks.js';

interface Case {
  name: string;
  token: string;
  outcome: 'ok' | 'unknown_kid' | 'unsupported_alg' | 'bad_signature' | 'malformed';
  claims?: Record<string, unknown>;
}

interface Fixture {
  jwks: JwkSet;
  cases: Case[];
}

const fixturePath = fileURLToPath(
  new URL('../../../../spec/core/testcases/jwt-verify.json', import.meta.url),
);
const fixture: Fixture = JSON.parse(readFileSync(fixturePath, 'utf-8'));

describe('verifySignature (spec/core/jwt-verify.md)', () => {
  it('has a non-empty fixture', () => {
    expect(fixture.cases.length).toBeGreaterThan(0);
  });

  for (const testCase of fixture.cases) {
    it(`case: ${testCase.name}`, async () => {
      const outcome = await verifySignature(fixture.jwks, testCase.token);
      expect(outcome.outcome).toBe(testCase.outcome);
      if (testCase.outcome === 'ok' && outcome.outcome === 'ok') {
        expect(outcome.claims).toEqual(testCase.claims);
      }
    });
  }
});
