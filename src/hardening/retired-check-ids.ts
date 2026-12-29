/**
 * The register of retired check ids.
 *
 * A check id is public once a release carries it: reports, ignore entries and
 * other projects' tables pin it by its string. So a published id is never
 * dropped without a record and never given to a different check. An id that
 * leaves the inventory (the TAXONOMY_MAP keys and TAXONOMY_EXEMPT_CHECKIDS)
 * is entered here, with the release that removed it and the ids that stand in
 * for it, and it stays here for good.
 *
 * `check-metadata --json` publishes this list as `retired`.
 * `__tests__/hardening/published-check-ids.test.ts` holds it to the id list of
 * every published release (`__tests__/fixtures/published-check-ids.json`): an
 * id a release carried is in the inventory or in this register, and never in
 * both.
 */
export interface RetiredCheckId {
  /** The id as the releases before `removedIn` carried it. */
  id: string;
  /** The first release whose inventory does not hold the id (X.Y.Z). */
  removedIn: string;
  /** The inventory ids that stand in for it, closest first. Empty when none does. */
  replacedBy: string[];
}

const RETIRED: readonly RetiredCheckId[] = [
  // The three below left the inventory together. Each was the only id of its
  // prefix, and `explain <id>` still answers for each one (REMOVED_CHECKS in
  // src/explain-registry.ts names the same replacement).
  { id: 'CODEINJ-001', removedIn: '0.34.0', replacedBy: ['NEMO-005'] },
  { id: 'ENVLEAK-001', removedIn: '0.34.0', replacedBy: ['NEMO-007'] },
  { id: 'TMPPATH-001', removedIn: '0.34.0', replacedBy: ['NEMO-006'] },
];

/** Every retired id with its release and replacements, sorted by id. */
export function getRetiredCheckIds(): RetiredCheckId[] {
  return RETIRED.map((e) => ({ ...e, replacedBy: [...e.replacedBy] })).sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
  );
}

/** The register entry of `checkId`, or undefined when the id is not retired. */
export function getRetiredCheckId(checkId: string): RetiredCheckId | undefined {
  const found = RETIRED.find((e) => e.id === checkId);
  return found ? { ...found, replacedBy: [...found.replacedBy] } : undefined;
}
