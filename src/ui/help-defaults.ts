/**
 * One statement of a default per help line (#505).
 *
 * Commander appends `(default: <value>)` to an option or argument that has a
 * default value. Several descriptions here already say what the default is,
 * in words the value alone cannot carry (`defaults to current directory`,
 * `default: ~/.nemoclaw or ~/.openshell`), so help printed two:
 *
 *   directory  Agent directory to scan (default: current directory) (default: "")
 *
 * `withoutRepeatedDefault` returns the entry unchanged when its description
 * names no default, and otherwise a copy that Commander renders without its
 * own suffix. The copy keeps the prototype, so choices, env and preset notes
 * are rendered as before; the original entry, which parsing reads, is never
 * modified.
 */

/** `(default: …)`, `(defaults to …)` or `(default …)` in a description. */
const STATES_DEFAULT = /\(defaults?(?::| to)? [^)]+\)/i;

/** Whether a help description already states the default in its own words. */
export function statesOwnDefault(description: string | undefined): boolean {
  return typeof description === 'string' && STATES_DEFAULT.test(description);
}

export function withoutRepeatedDefault<T extends { description: string; defaultValue?: unknown }>(entry: T): T {
  if (entry.defaultValue === undefined || !statesOwnDefault(entry.description)) return entry;
  const copy = Object.create(Object.getPrototypeOf(entry)) as T;
  Object.assign(copy, entry, { defaultValue: undefined });
  return copy;
}
