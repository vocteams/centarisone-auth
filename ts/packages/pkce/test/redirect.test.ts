import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { allowsRedirect, isLiteralLocalhost, isLoopbackHttpUri } from '../src/redirect.js';

interface Case {
  name: string;
  registered: string;
  requested: string;
  allowed: boolean;
}

const fixturePath = fileURLToPath(
  new URL('../../../../spec/pkce/testcases/redirect-uri.json', import.meta.url),
);
const cases: Case[] = JSON.parse(readFileSync(fixturePath, 'utf-8'));

describe('allowsRedirect (spec/pkce/redirect-uri.md)', () => {
  it('has a non-empty fixture', () => {
    expect(cases.length).toBeGreaterThan(0);
  });

  for (const testCase of cases) {
    it(`case: ${testCase.name}`, () => {
      expect(allowsRedirect(testCase.registered, testCase.requested)).toBe(testCase.allowed);
    });
  }

  it('detects the literal hostname localhost, with no loopback-IP exception', () => {
    expect(isLiteralLocalhost('http://localhost:0/callback')).toBe(true);
    expect(isLiteralLocalhost('http://127.0.0.1:0/callback')).toBe(false);
    expect(isLiteralLocalhost('http://[::1]:0/callback')).toBe(false);
  });

  it('accepts only http to a literal loopback IP as a loopback http URI', () => {
    expect(isLoopbackHttpUri('http://127.0.0.1:54321/callback')).toBe(true);
    expect(isLoopbackHttpUri('http://[::1]:54321/callback')).toBe(true);
    expect(isLoopbackHttpUri('http://localhost:54321/callback')).toBe(false);
    expect(isLoopbackHttpUri('https://127.0.0.1:54321/callback')).toBe(false);
    expect(isLoopbackHttpUri('https://attacker.example.com/callback')).toBe(false);
  });
});
