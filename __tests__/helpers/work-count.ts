/**
 * Counts the work a piece of code does, for a test that guards against slow
 * code. A count is the same on an idle machine and a busy one; a number of
 * milliseconds is not.
 *
 * `countRegExpTests` counts the calls to `RegExp.prototype.test`. The line
 * walkers of src/hardening/scanner.ts ask one per token, so the count stands
 * for the steps a walk takes, whichever caller started it.
 *
 * `limit` stops a run whose count goes far past what the test allows, so a
 * slow form fails in seconds. The call past the limit throws; the code under
 * test may catch that, so the count is returned whether or not it reached the
 * caller.
 */
export async function countRegExpTests(run: () => unknown, limit = Infinity): Promise<number> {
  const original = RegExp.prototype.test;
  let calls = 0;
  RegExp.prototype.test = function (this: RegExp, text: string): boolean {
    if (++calls > limit) throw new WorkLimitExceeded(limit);
    return original.call(this, text);
  };
  try {
    await run();
  } catch (err) {
    if (!(err instanceof WorkLimitExceeded)) throw err;
  } finally {
    RegExp.prototype.test = original;
  }
  return calls;
}

class WorkLimitExceeded extends Error {
  constructor(limit: number) {
    super(`more than ${limit} calls`);
  }
}
