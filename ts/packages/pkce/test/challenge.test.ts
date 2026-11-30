import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { codeChallengeS256, generateCodeVerifier, generateOpaqueToken } from '../src/challenge.js';

interface Case {
  name: string;
  code_verifier: string;
  code_challenge: string;
}

const fixturePath = fileURLToPath(
  new URL('../../../../spec/pkce/testcases/pkce-challenge.json', import.meta.url),
);
const cases: Case[] = JSON.parse(readFileSync(fixturePath, 'utf-8'));

const VERIFIER_CHARS = /^[A-Za-z0-9\-._~]+$/;

describe('codeChallengeS256 (spec/pkce/pkce-challenge.md)', () => {
  it('has a non-empty fixture', () => {
    expect(cases.length).toBeGreaterThan(0);
  });

  for (const testCase of cases) {
    it(`case: ${testCase.name}`, () => {
      expect(codeChallengeS256(testCase.code_verifier)).toBe(testCase.code_challenge);
    });
  }

  it('generates a verifier of the requested length and alphabet', () => {
    for (const len of [43, 60, 128]) {
      const v = generateCodeVerifier(len);
      expect(v).toHaveLength(len);
      expect(v).toMatch(VERIFIER_CHARS);
    }
  });

  it('never reuses a generated verifier', () => {
    const a = generateCodeVerifier(43);
    const b = generateCodeVerifier(43);
    expect(a).not.toBe(b);
  });

  it('rejects an out-of-range length', () => {
    expect(() => generateCodeVerifier(10)).toThrow(RangeError);
    expect(() => generateCodeVerifier(129)).toThrow(RangeError);
  });

  it('generates distinct opaque tokens for state/nonce', () => {
    const a = generateOpaqueToken();
    const b = generateOpaqueToken();
    expect(a).not.toBe(b);
    expect(a.length).toBeGreaterThan(20);
  });
});
