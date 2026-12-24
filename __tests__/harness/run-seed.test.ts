/**
 * The seed a generated-case test draws its cases from
 * (__tests__/helpers/run-seed.ts).
 *
 * A generator seeded with a constant tests the same cases on every run. The
 * helper gives a test a seed that differs from run to run, takes it from
 * HMA_TEST_SEED when that is set so a failing run can be repeated, and writes
 * the seed once, in the form the variable takes.
 *
 * The helper keeps its seed for the life of the process, which is one test
 * file. Each case below therefore loads a copy of its own, and holds standard
 * error while it does, so the lines the copies write stay out of this file's
 * output and can be read back.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { SEED_VARIABLE, parseSeed, seedLine } from '../helpers/run-seed';

const LINE = /^HMA_TEST_SEED=0x[0-9a-f]{8}\n$/;

/** A newly loaded helper under `value` for HMA_TEST_SEED, and every line it writes to standard error. */
async function freshHelper(value: string | undefined): Promise<{ runSeed: () => number; written: string[] }> {
  vi.resetModules();
  vi.stubEnv(SEED_VARIABLE, value);
  const written: string[] = [];
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => {
    written.push(String(chunk));
    return true;
  });
  const { runSeed } = await import('../helpers/run-seed');
  return { runSeed, written };
}

describe('the seed of a run', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.resetModules();
  });

  it('uses HMA_TEST_SEED when set and draws a new seed when it is not', async () => {
    expect(SEED_VARIABLE).toBe('HMA_TEST_SEED');

    // Set: exactly that value, in either notation, at both ends of the range.
    const given: Array<[string, number]> = [
      ['0x1987', 0x1987],
      ['6535', 6535],
      ['0X00001987', 0x1987],
      ['0', 0],
      ['0xffffffff', 0xffffffff],
      ['4294967295', 4294967295],
    ];
    for (const [text, value] of given) {
      const { runSeed } = await freshHelper(text);
      expect(runSeed(), text).toBe(value);
      expect(runSeed(), `${text}, asked again`).toBe(value);
    }

    // Not set, or set to nothing: a seed in range that is not the same on
    // every load. Eight loads all drawing one value has a chance of 2^-224.
    const drawn = new Set<number>();
    for (let load = 0; load < 8; load++) {
      const { runSeed } = await freshHelper(load % 2 === 0 ? undefined : '');
      const seed = runSeed();
      expect(Number.isInteger(seed), `load ${load}: ${seed}`).toBe(true);
      expect(seed).toBeGreaterThanOrEqual(0);
      expect(seed).toBeLessThanOrEqual(0xffffffff);
      expect(runSeed(), `load ${load}, asked again`).toBe(seed);
      drawn.add(seed);
    }
    expect(drawn.size).toBeGreaterThan(1);
  });

  it('writes one line, HMA_TEST_SEED=0x…, on the first call and nothing after it', async () => {
    const set = await freshHelper('6535');
    expect(set.written).toEqual([]);
    set.runSeed();
    set.runSeed();
    set.runSeed();
    expect(set.written).toEqual(['HMA_TEST_SEED=0x00001987\n']);

    const unset = await freshHelper(undefined);
    expect(unset.written).toEqual([]);
    const seed = unset.runSeed();
    unset.runSeed();
    expect(unset.written).toHaveLength(1);
    expect(unset.written[0]).toMatch(LINE);
    expect(unset.written[0]).toBe(`${seedLine(seed)}\n`);
  });

  it('a run repeated with the line it printed draws the same seed', async () => {
    const first = await freshHelper(undefined);
    const seed = first.runSeed();
    const printed = first.written[0].trim();
    expect(printed.startsWith(`${SEED_VARIABLE}=`)).toBe(true);

    const again = await freshHelper(printed.slice(SEED_VARIABLE.length + 1));
    expect(again.runSeed()).toBe(seed);
    expect(again.written).toEqual(first.written);
  });

  it('refuses a value that is not a seed instead of drawing one', async () => {
    const refused = ['abc', '0x', '0xg1', '-1', '1.5', '1e3', '4294967296', '0x100000000', '12 34', ' '];
    for (const text of refused) {
      expect(() => parseSeed(text), JSON.stringify(text)).toThrow(/HMA_TEST_SEED is .*expected a whole number/);
      const { runSeed, written } = await freshHelper(text);
      expect(() => runSeed(), JSON.stringify(text)).toThrow(/HMA_TEST_SEED/);
      expect(written, JSON.stringify(text)).toEqual([]);
    }
  });
});
