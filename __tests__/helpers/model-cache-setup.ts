/**
 * Vitest global setup: the classifier model is fetched at most once per run.
 *
 * Runs once, in the main vitest process, before any test worker starts, so
 * the variable set here is in the environment every worker, and every scan a
 * test spawns with `{ ...process.env }`, inherits. See model-cache.ts.
 *
 * - NANOMIND_MODEL_DIR already set, to anything (empty included), is the
 *   choice of whoever started the run, or of an enclosing run of the suite,
 *   and is left as it is: nothing is fetched here.
 * - `vitest list` collects and runs no test, so it fetches nothing.
 * - When the fill fails, one line says so and NANOMIND_MODEL_DIR is set
 *   empty, which the classifier treats as unset: each scan downloads on its
 *   own, as it did before, and a nested run does not try the fill again.
 *
 * A test that needs a machine with no model removes NANOMIND_MODEL_DIR from
 * the environment it gives its scan.
 */
import { fillModelCache, MODEL_CACHE_DIR } from './model-cache';

export default async function setup(): Promise<void> {
  if (process.env.NANOMIND_MODEL_DIR !== undefined) return;
  if (process.argv[2] === 'list') return;
  const result = await fillModelCache(MODEL_CACHE_DIR);
  if (result.ok) {
    process.env.NANOMIND_MODEL_DIR = MODEL_CACHE_DIR;
    return;
  }
  process.env.NANOMIND_MODEL_DIR = '';
  process.stderr.write(
    `model cache: the classifier model could not be placed in ${MODEL_CACHE_DIR} (${result.reason}); ` +
      'each scan that needs it downloads it on its own this run.\n',
  );
}
