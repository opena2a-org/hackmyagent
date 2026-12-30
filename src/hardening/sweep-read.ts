/**
 * #1305 — the key under which a finding says that it does not stand in for
 * the `--nanomind` coverage sweep's read of its file.
 *
 * The sweep reads the files that carry no high or critical attack finding. A
 * finding from a route that did not exist when a file was last swept would
 * take that file out of the sweep by being reported: the JSON Web Token found
 * by the shape of its value in a source file is such a route, and whether a
 * file holds one is for the file's author to decide. A finding carrying this
 * key is reported and scored like any other. Two places read the key, both in
 * `nanomind-core/orchestrate.ts`: the sweep, which reads the file as it did
 * before the finding existed, and the per-finding stage, which analyzes ten
 * findings and gives a finding with the key the places the others leave.
 *
 * The producer of the route sets it, by the route and nothing else. No part of
 * the scanned content is consulted to set it or to read it.
 *
 * A symbol, for the reasons `FIX_LINES` is one: `JSON.stringify` never
 * serializes it, so no report carries it, and object spread copies it through
 * the copies a finding goes through between the analyzer and the sweep.
 * `Symbol.for` so a second copy of this module resolves the same key.
 */
export const KEEPS_FILE_IN_SWEEP: unique symbol = Symbol.for('hackmyagent.keepsFileInSweep');

/** What a finding that carries the key looks like to a reader. */
export interface SweepReadCarrier {
  readonly [KEEPS_FILE_IN_SWEEP]?: true;
}

/** True when the finding carries the key. */
export function keepsFileInSweep(finding: object): boolean {
  return (finding as SweepReadCarrier)[KEEPS_FILE_IN_SWEEP] === true;
}

/** The severities at which a finding takes its file out of the sweep. */
function takesFileOutOfSweep(severity: string | undefined): boolean {
  return severity === 'critical' || severity === 'high';
}

/**
 * Whether one record that stands for several findings of one place carries
 * the key: it does when a finding that carries it is among them and none of
 * the others is high or critical. One finding without the key at high or
 * critical took the file out of the sweep before, and still does.
 */
export function groupKeepsFileInSweep(
  group: ReadonlyArray<{ severity?: string }>,
): boolean {
  return (
    group.some(keepsFileInSweep) &&
    !group.some(f => !keepsFileInSweep(f) && takesFileOutOfSweep(f.severity))
  );
}

/**
 * The key of a record whose severity another finding was merged into. `was`
 * is the record before the merge, `now` its severity after, `merged` the
 * finding merged in.
 *
 * A record raised to high or critical by a finding that carries the key
 * carries it from then on. A finding without the key, itself high or
 * critical, removes it: that finding holds the record there on its own.
 * Anything else leaves the record as it was.
 */
export function mergedKeepsFileInSweep(
  was: { severity?: string },
  now: string,
  merged: { severity?: string },
): boolean {
  if (!takesFileOutOfSweep(now)) return keepsFileInSweep(was);
  if (keepsFileInSweep(merged)) return keepsFileInSweep(was) || !takesFileOutOfSweep(was.severity);
  if (takesFileOutOfSweep(merged.severity)) return false;
  return keepsFileInSweep(was);
}
