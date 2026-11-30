import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { CheckError, type CheckErrorReason, decodeAuthzResponse, type Reason } from '../src/authz.js';

interface Case {
  name: string;
  status: number;
  body: string;
  outcome: 'decision' | 'rejected';
  allowed?: boolean;
  reason?: string;
  by?: string;
}

const fixturePath = fileURLToPath(
  new URL('../../../../spec/verify/testcases/authz-check.json', import.meta.url),
);
const cases: Case[] = JSON.parse(readFileSync(fixturePath, 'utf-8'));

describe('decodeAuthzResponse (spec/verify/authz-check.md)', () => {
  it('has a non-empty fixture', () => {
    expect(cases.length).toBeGreaterThan(0);
  });

  for (const testCase of cases) {
    it(`case: ${testCase.name}`, () => {
      if (testCase.outcome === 'decision') {
        const decision = decodeAuthzResponse(testCase.status, testCase.body);
        expect(decision.allowed).toBe(testCase.allowed);
        expect(decision.reason).toBe(testCase.reason as Reason);
        expect(decision.by ?? null).toBe(testCase.by ?? null);
        return;
      }

      let caught: unknown;
      try {
        decodeAuthzResponse(testCase.status, testCase.body);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CheckError);
      expect((caught as CheckError).reason).toBe(testCase.reason as CheckErrorReason);
    });
  }
});
