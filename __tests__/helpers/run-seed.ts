/**
 * The seed of a run's generated cases.
 *
 * A test that draws its cases from a generator seeded with a constant tests
 * the same cases for ever. `runSeed` gives such a test a seed that differs
 * from one run to the next, and says which one it was, so a failing run can
 * be repeated exactly:
 *
 *     HMA_TEST_SEED=0x5f3a91c2 npx vitest run <the file that failed>
 *
 *   - with the environment variable HMA_TEST_SEED set, in decimal or in `0x`
 *     hexadecimal, the seed is exactly that value;
 *   - with it unset or empty, the seed is drawn anew;
 *   - a value that is not a whole number from 0 to 0xffffffff is an error. It
 *     is not replaced by a drawn seed: a mistyped seed would then look like a
 *     repeat of the failing run while testing other cases.
 *
 * The first call writes one line, `HMA_TEST_SEED=0x…` with eight hexadecimal
 * digits, to standard error; later calls return the same seed and write
 * nothing. A test file calls it at module scope, so the line is written while
 * the file is collected, before its first case runs. Each test file runs in a
 * process of its own, so the line appears once for each file that draws.
 *
 * The line is written to the stream directly: `console.log` from a test is
 * held back by some reporters, and a JSON reporter owns standard output.
 *
 * A failing generated case names the seed and its own index in the message;
 * `seedLine` is the text to put there, in the form the variable takes.
 *
 * Contract pinned by __tests__/harness/run-seed.test.ts.
 */
import { randomInt } from 'node:crypto';

/** The environment variable that fixes the seed of a run. */
export const SEED_VARIABLE = 'HMA_TEST_SEED';

/** A seed is an unsigned 32-bit integer, the state the suite's generators take. */
const SEED_COUNT = 2 ** 32;

const DECIMAL = /^[0-9]+$/;
const HEXADECIMAL = /^0[xX][0-9a-fA-F]+$/;

let seed: number | undefined;

/** The seed `text` writes, in decimal or `0x` hexadecimal. Anything else is an error. */
export function parseSeed(text: string): number {
  const written = text.trim();
  const value = DECIMAL.test(written) || HEXADECIMAL.test(written) ? Number(written) : Number.NaN;
  if (!Number.isInteger(value) || value < 0 || value >= SEED_COUNT) {
    throw new Error(
      `${SEED_VARIABLE} is ${JSON.stringify(text)}: expected a whole number from 0 to 0xffffffff, ` +
        'in decimal or 0x hexadecimal',
    );
  }
  return value;
}

/** `HMA_TEST_SEED=0x…` for `value`: the line a run prints, and the setting that repeats it. */
export function seedLine(value: number): string {
  return `${SEED_VARIABLE}=0x${value.toString(16).padStart(8, '0')}`;
}

/** The seed of this run: HMA_TEST_SEED when it is set, a newly drawn value when it is not. */
export function runSeed(): number {
  if (seed === undefined) {
    const given = process.env[SEED_VARIABLE];
    seed = given === undefined || given === '' ? randomInt(SEED_COUNT) : parseSeed(given);
    process.stderr.write(`${seedLine(seed)}\n`);
  }
  return seed;
}
