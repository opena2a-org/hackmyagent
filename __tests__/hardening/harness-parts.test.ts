/**
 * Every check in CHECK_DEFINITIONS has one place among the parts of a harness
 * (src/hardening/harness-parts.ts). A check in a new category, or an exception
 * left behind by a removed check, fails here.
 */
import { describe, it, expect } from 'vitest';
import { CHECK_DEFINITIONS } from '../../src/hardening/check-definitions';
import {
  HARNESS_PARTS,
  HARNESS_PART_BY_CATEGORY,
  HARNESS_PART_EXCEPTIONS,
  harnessPartOf,
} from '../../src/hardening/harness-parts';

const ids = Object.keys(CHECK_DEFINITIONS);
const categories = new Set(ids.map((id) => CHECK_DEFINITIONS[id].category));

describe('every static check has exactly one place', () => {
  it('lists the eight places by their printed names', () => {
    expect(HARNESS_PARTS).toEqual([
      'Permissions and tool boundaries',
      'Instructions and context files',
      'Secrets and credentials',
      'Extensions',
      'Memory and sessions',
      'Network and outside calls',
      'The record',
      'Not about the harness',
    ]);
  });

  it('gives every check id one of the eight places', () => {
    expect(ids.length).toBeGreaterThan(0);
    const unplaced = ids.filter((id) => HARNESS_PARTS.filter((part) => part === harnessPartOf(id)).length !== 1);
    expect(unplaced).toEqual([]);
  });

  it('has a row for every category, and no row for a category no check has', () => {
    expect(Object.keys(HARNESS_PART_BY_CATEGORY).sort()).toEqual([...categories].sort());
  });

  it('names only existing checks as exceptions', () => {
    expect(Object.keys(HARNESS_PART_EXCEPTIONS).filter((id) => !ids.includes(id))).toEqual([]);
  });

  it('places each exception somewhere other than its category', () => {
    const redundant = Object.entries(HARNESS_PART_EXCEPTIONS)
      .filter(([id, part]) => HARNESS_PART_BY_CATEGORY[CHECK_DEFINITIONS[id]?.category] === part)
      .map(([id]) => id);
    expect(redundant).toEqual([]);
    for (const [id, part] of Object.entries(HARNESS_PART_EXCEPTIONS)) {
      expect(harnessPartOf(id), id).toBe(part);
    }
  });

  it('puts at least one check in every place', () => {
    const used = new Set(ids.map(harnessPartOf));
    expect(HARNESS_PARTS.filter((part) => !used.has(part))).toEqual([]);
  });

  it('gives no place to an id no check carries', () => {
    expect(harnessPartOf('NO-SUCH-CHECK-001')).toBeUndefined();
    expect(harnessPartOf('constructor')).toBeUndefined();
  });
});
