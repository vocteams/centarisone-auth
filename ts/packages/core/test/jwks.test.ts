import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { CachedJwks, type Jwk, type JwkSet } from '../src/jwks.js';

interface Step {
  at_secs: number;
  lookup_kid: string;
  expect_fetch_count: number;
  expect_found: boolean;
}

interface Case {
  name: string;
  ttl_secs: number;
  fetches: string[][];
  steps: Step[];
}

const fixturePath = fileURLToPath(
  new URL('../../../../spec/core/testcases/jwks-cache.json', import.meta.url),
);
const cases: Case[] = JSON.parse(readFileSync(fixturePath, 'utf-8'));

function setOf(kids: string[]): JwkSet {
  return {
    keys: kids.map(
      (kid): Jwk => ({ kid, kty: 'RSA', alg: 'RS256', n: 'n', e: 'AQAB' }),
    ),
  };
}

describe('CachedJwks (spec/core/jwks-cache.md)', () => {
  it('has a non-empty fixture', () => {
    expect(cases.length).toBeGreaterThan(0);
  });

  for (const testCase of cases) {
    it(`case: ${testCase.name}`, async () => {
      let callIdx = 0;
      let now = 0;
      const fetches = testCase.fetches;
      const cache = new CachedJwks(
        testCase.ttl_secs,
        async () => setOf(fetches[callIdx++] ?? []),
        () => now,
      );

      for (const step of testCase.steps) {
        now = step.at_secs;
        let found = true;
        try {
          await cache.find(step.lookup_kid);
        } catch {
          found = false;
        }
        expect(found, `case ${testCase.name} step at ${step.at_secs}`).toBe(step.expect_found);
        expect(cache.fetchCount(), `case ${testCase.name} step at ${step.at_secs}`).toBe(
          step.expect_fetch_count,
        );
      }
    });
  }
});
