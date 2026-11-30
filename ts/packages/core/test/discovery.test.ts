import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parseDiscovery } from '../src/discovery.js';

interface Case {
  name: string;
  document: unknown;
  error?: boolean;
  issuer?: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  jwks_uri?: string;
}

const fixturePath = fileURLToPath(
  new URL('../../../../spec/core/testcases/discovery.json', import.meta.url),
);
const cases: Case[] = JSON.parse(readFileSync(fixturePath, 'utf-8'));

describe('parseDiscovery (spec/core/discovery.md)', () => {
  it('has a non-empty fixture', () => {
    expect(cases.length).toBeGreaterThan(0);
  });

  for (const testCase of cases) {
    it(`case: ${testCase.name}`, () => {
      if (testCase.error) {
        expect(() => parseDiscovery(testCase.document)).toThrow();
        return;
      }
      const parsed = parseDiscovery(testCase.document);
      expect(parsed.issuer).toBe(testCase.issuer);
      expect(parsed.authorizationEndpoint).toBe(testCase.authorization_endpoint);
      expect(parsed.tokenEndpoint).toBe(testCase.token_endpoint);
      expect(parsed.jwksUri).toBe(testCase.jwks_uri);
    });
  }
});
