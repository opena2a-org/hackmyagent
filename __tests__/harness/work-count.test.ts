/**
 * `countRegExpTests` (__tests__/helpers/work-count.ts) counts pattern tests,
 * for the tests that hold a line walker to a number of steps.
 */
import { describe, it, expect } from 'vitest';
import { countRegExpTests } from '../helpers/work-count';

describe('countRegExpTests', () => {
  const testTimes = (n: number) => (): void => {
    for (let i = 0; i < n; i++) /a/.test('a');
  };

  it('counts each call and leaves its answer alone', async () => {
    const answers: boolean[] = [];
    const calls = await countRegExpTests(() => {
      answers.push(/a/.test('a'), /a/.test('b'));
    });
    expect(calls).toBe(2);
    expect(answers).toEqual([true, false]);
  });

  it('counts across an await', async () => {
    const calls = await countRegExpTests(async () => {
      testTimes(3)();
      await Promise.resolve();
      testTimes(4)();
    });
    expect(calls).toBe(7);
  });

  it('stops a run past the limit, and still returns a count above it', async () => {
    expect(await countRegExpTests(testTimes(1_000_000), 10)).toBe(11);
    // Code that catches what a test throws cannot hide the count.
    const swallow = (): void => {
      try {
        testTimes(1_000_000)();
      } catch {
        // as a scanner skips a file it cannot read
      }
    };
    expect(await countRegExpTests(swallow, 10)).toBe(11);
  });

  it('puts the original back, after an error of the run too', async () => {
    const original = RegExp.prototype.test;
    await countRegExpTests(testTimes(1_000), 10);
    expect(RegExp.prototype.test).toBe(original);
    await expect(countRegExpTests(() => { throw new Error('from the run'); })).rejects.toThrow('from the run');
    expect(RegExp.prototype.test).toBe(original);
  });
});
