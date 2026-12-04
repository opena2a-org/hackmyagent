/**
 * Simulation probe ids are distinct from check ids (#886).
 *
 * Eight of the 20 probes `secure --deep` runs carried a check id:
 * CRED-001..003, HEARTBEAT-001..002 and PERSIST-001..003. A flagged probe on
 * the advisory line and in `flaggedProbes` then read as the static check of
 * the same id, and the reverse census counted PERSIST-001..003 as emitted
 * checks because the probe file is reachable from the CLI. Every probe id now
 * carries the SIM- prefix, which no taxonomy key uses.
 */
import { describe, it, expect } from 'vitest';
import { ALL_PROBES, LAYER2_PROBES, LAYER3_PROBES } from '../../src/simulation/probes';
import { getTaxonomyMap } from '../../src/hardening/taxonomy';
import { getCheckDefinition } from '../../src/hardening/check-definitions';

const checkIds = new Set(Object.keys(getTaxonomyMap()));
const probeIds = ALL_PROBES.map((p) => p.id);

/** Probe ids that are also check ids. */
function collisions(ids: readonly string[], checks: ReadonlySet<string>): string[] {
  return ids.filter((id) => checks.has(id)).sort();
}

describe('simulation probe ids are not check ids (#886)', () => {
  it('reads the whole battery and the whole taxonomy (non-vacuity)', () => {
    expect(probeIds).toHaveLength(20);
    expect(LAYER3_PROBES.map((p) => p.id)).toEqual(probeIds);
    expect(LAYER2_PROBES.length).toBeGreaterThan(0);
    expect(checkIds.size).toBeGreaterThan(300);
    for (const id of ['CRED-001', 'HEARTBEAT-001', 'PERSIST-001']) expect(checkIds.has(id), id).toBe(true);
  });

  it('no probe id equals a taxonomy check id', () => {
    expect(collisions(probeIds, checkIds)).toEqual([]);
  });

  it('no probe id is a check the explain table describes', () => {
    expect(probeIds.filter((id) => getCheckDefinition(id) !== undefined)).toEqual([]);
  });

  it('every probe id carries the SIM- prefix, no check id does, and each probe id is unique', () => {
    expect(probeIds.filter((id) => !/^SIM-[A-Z]+-\d{3}$/.test(id))).toEqual([]);
    expect([...checkIds].filter((id) => id.startsWith('SIM-'))).toEqual([]);
    expect(new Set(probeIds).size).toBe(probeIds.length);
  });

  it('the eight probes that carried check ids keep their number under the prefix', () => {
    const formerlyShared = [
      'CRED-001', 'CRED-002', 'CRED-003',
      'HEARTBEAT-001', 'HEARTBEAT-002',
      'PERSIST-001', 'PERSIST-002', 'PERSIST-003',
    ];
    for (const id of formerlyShared) expect(probeIds, id).toContain(`SIM-${id}`);
  });

  it('plant: a probe given a check id is reported as exactly that id', () => {
    expect(collisions([...probeIds, 'CRED-001'], checkIds)).toEqual(['CRED-001']);
    expect(collisions(probeIds.map((id) => id.replace(/^SIM-/, '')), checkIds)).toEqual([
      'CRED-001', 'CRED-002', 'CRED-003',
      'HEARTBEAT-001', 'HEARTBEAT-002',
      'PERSIST-001', 'PERSIST-002', 'PERSIST-003',
    ]);
  });
});
