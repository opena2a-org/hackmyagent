/**
 * A check id that a release carried stays accounted for.
 *
 * Reports, ignore entries and other projects' tables pin check ids by their
 * string. CODEINJ-001, TMPPATH-001 and ENVLEAK-001 are in the published
 * 0.33.2 package and are not in the inventory of this tree, and before this
 * file only source comments said so: nothing failed when a published id was
 * deleted, and nothing failed if one was later given to a different check.
 *
 * Two lists are compared here, and neither is fetched:
 *
 *   - `__tests__/fixtures/published-check-ids.json`: for each release from
 *     0.33.2 on, the sorted union of the taxonomy keys and the exempt ids of
 *     that release's build. The 0.33.2 entry was read from the published
 *     package (its registry integrity value is in the entry); the change that
 *     cuts a release adds that release's entry with
 *     `scripts/record-check-ids.mjs`.
 *   - `src/hardening/retired-check-ids.ts`: the register of retired ids, each
 *     with the release that removed it and the ids that stand in for it.
 *
 * The rules: an id a release carried is in the inventory of this tree or in
 * the register, and a register id is not in the inventory. The two functions
 * below return the ids that break each rule, and are also run on lists made
 * here, so that the rules are shown to fail: with an empty register the three
 * ids above are returned, and an id put back in the inventory is returned.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { getTaxonomyMap, TAXONOMY_EXEMPT_CHECKIDS } from '../../src/hardening/taxonomy';
import { getRetiredCheckId, getRetiredCheckIds, type RetiredCheckId } from '../../src/hardening/retired-check-ids';
import { REMOVED_CHECKS } from '../../src/explain-registry';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { datedReleases } from '../helpers/recorded-release';
import { tempDir } from '../helpers/temp-dir';

const REPO_ROOT = path.join(__dirname, '..', '..');
const FIXTURE = path.join(REPO_ROOT, '__tests__', 'fixtures', 'published-check-ids.json');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'record-check-ids.mjs');

interface PublishedRelease {
  version: string;
  npmIntegrity?: string;
  ids: string[];
}

const VERSION_RE = /^(\d+)\.(\d+)\.(\d+)$/;
const ID_RE = /^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$/;

function compareVersions(a: string, b: string): number {
  const x = VERSION_RE.exec(a)!.slice(1).map(Number);
  const y = VERSION_RE.exec(b)!.slice(1).map(Number);
  for (let i = 0; i < 3; i++) {
    if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  }
  return 0;
}

/** The inventory of this tree, taken the way each fixture entry was: taxonomy keys and exempt ids. */
function currentInventory(): string[] {
  return [...new Set([...Object.keys(getTaxonomyMap()), ...TAXONOMY_EXEMPT_CHECKIDS])].sort();
}

/** Ids a release carried that are neither in `inventory` nor in `retired`, each with the releases that carried it. */
function unaccountedIds(releases: PublishedRelease[], inventory: string[], retired: RetiredCheckId[]): string[] {
  const held = new Set([...inventory, ...retired.map((e) => e.id)]);
  const carriedBy = new Map<string, string[]>();
  for (const release of releases) {
    for (const id of release.ids) {
      if (held.has(id)) continue;
      carriedBy.set(id, [...(carriedBy.get(id) ?? []), release.version]);
    }
  }
  return [...carriedBy.entries()].map(([id, versions]) => `${id} (published in ${versions.join(', ')})`).sort();
}

/** Register ids that are also in `inventory`. */
function retiredIdsInInventory(inventory: string[], retired: RetiredCheckId[]): string[] {
  const held = new Set(inventory);
  return retired.map((e) => e.id).filter((id) => held.has(id)).sort();
}

const releases: PublishedRelease[] = JSON.parse(readFileSync(FIXTURE, 'utf8')).releases;
const inventory = currentInventory();
const retired = getRetiredCheckIds();

describe('published check ids stay in the inventory or in the retired register', () => {
  it('every id a release carried is in the inventory or in the retired register', () => {
    // A failure names each id and the releases that carried it. Put the id
    // back, or enter it in src/hardening/retired-check-ids.ts with the
    // release that removed it and the ids that stand in for it.
    expect(unaccountedIds(releases, inventory, retired)).toEqual([]);
  });

  it('no retired id is an inventory id', () => {
    // A retired id is not given to another check: a new check takes a new id.
    expect(retiredIdsInInventory(inventory, retired)).toEqual([]);
  });

  it('with an empty register, exactly the retired ids are reported', () => {
    expect(retired.length).toBeGreaterThan(0);
    const reported = unaccountedIds(releases, inventory, []).map((line) => line.split(' ')[0]);
    expect(reported).toEqual(retired.map((e) => e.id));
    expect(unaccountedIds(releases, inventory, [])).toEqual(
      expect.arrayContaining([
        'CODEINJ-001 (published in 0.33.2)',
        'ENVLEAK-001 (published in 0.33.2)',
        'TMPPATH-001 (published in 0.33.2)',
      ]),
    );
  });

  it('a published id deleted from the inventory with no register entry is reported', () => {
    const victim = releases[releases.length - 1].ids.find((id) => inventory.includes(id))!;
    expect(victim).toBeDefined();
    const without = inventory.filter((id) => id !== victim);
    const carriedIn = releases.filter((r) => r.ids.includes(victim)).map((r) => r.version);
    expect(unaccountedIds(releases, without, retired)).toEqual([`${victim} (published in ${carriedIn.join(', ')})`]);
    // Entered in the register, the same deletion is accounted for.
    const entered = [...retired, { id: victim, removedIn: '999.0.0', replacedBy: [] }];
    expect(unaccountedIds(releases, without, entered)).toEqual([]);
  });

  it('a retired id put back in the inventory is reported', () => {
    for (const entry of retired) {
      expect(retiredIdsInInventory([...inventory, entry.id], retired)).toEqual([entry.id]);
    }
    expect(retiredIdsInInventory(['A-1', 'B-1'], [{ id: 'B-1', removedIn: '1.0.0', replacedBy: ['A-1'] }])).toEqual(['B-1']);
  });
});

describe('the retired register', () => {
  it('is seeded with the three ids 0.33.2 carried, each with its replacement', () => {
    expect(getRetiredCheckId('CODEINJ-001')).toEqual({ id: 'CODEINJ-001', removedIn: '0.34.0', replacedBy: ['NEMO-005'] });
    expect(getRetiredCheckId('TMPPATH-001')).toEqual({ id: 'TMPPATH-001', removedIn: '0.34.0', replacedBy: ['NEMO-006'] });
    expect(getRetiredCheckId('ENVLEAK-001')).toEqual({ id: 'ENVLEAK-001', removedIn: '0.34.0', replacedBy: ['NEMO-007'] });
    expect(getRetiredCheckId('NEMO-005')).toBeUndefined();
  });

  it('lists each id once, sorted, with a release and replacements that are inventory ids', () => {
    const ids = retired.map((e) => e.id);
    expect(ids).toEqual([...new Set(ids)].sort());
    const held = new Set(inventory);
    for (const entry of retired) {
      expect(entry.id, 'id shape').toMatch(ID_RE);
      expect(entry.removedIn, `${entry.id}: removedIn`).toMatch(VERSION_RE);
      expect(new Set(entry.replacedBy).size, `${entry.id}: a replacement is listed twice`).toBe(entry.replacedBy.length);
      for (const replacement of entry.replacedBy) {
        expect(held.has(replacement), `${entry.id}: replacement ${replacement} is not an inventory id`).toBe(true);
      }
    }
  });

  it('hands out copies, so a caller cannot change the register', () => {
    const first = getRetiredCheckIds();
    first[0].replacedBy.push('X-1');
    first.pop();
    expect(getRetiredCheckIds()).toEqual(retired);
    getRetiredCheckId(retired[0].id)!.replacedBy.push('X-1');
    expect(getRetiredCheckId(retired[0].id)).toEqual(retired[0]);
  });

  it('names as removedIn the first release that does not carry the id', () => {
    for (const entry of retired) {
      const carriedIn = releases.filter((r) => r.ids.includes(entry.id)).map((r) => r.version);
      expect(carriedIn.length, `${entry.id}: no published release carried it`).toBeGreaterThan(0);
      // removedIn is a release in the list, or one not cut yet.
      const latest = releases[releases.length - 1].version;
      expect(
        releases.some((r) => r.version === entry.removedIn) || compareVersions(entry.removedIn, latest) > 0,
        `${entry.id}: removedIn ${entry.removedIn} is neither a listed release nor later than ${latest}`,
      ).toBe(true);
      for (const release of releases) {
        // From the first release that carried it up to removedIn, every
        // release carries it; from removedIn on, none does.
        const expected =
          compareVersions(release.version, carriedIn[0]) >= 0 && compareVersions(release.version, entry.removedIn) < 0;
        expect(release.ids.includes(entry.id), `${entry.id} in ${release.version} (removedIn ${entry.removedIn})`).toBe(expected);
      }
    }
  });

  it('agrees with the removed checks `explain` answers for', () => {
    for (const [id, replacement] of Object.entries(REMOVED_CHECKS)) {
      expect(getRetiredCheckId(id)?.replacedBy, `${id} is answered by explain as removed`).toContain(replacement);
    }
  });
});

describe('the list of published check ids', () => {
  const packageVersion: string = JSON.parse(readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')).version;

  it('holds one entry per release, in release order, each a sorted list of distinct ids', () => {
    expect(releases.length).toBeGreaterThan(0);
    for (const [i, release] of releases.entries()) {
      expect(release.version).toMatch(VERSION_RE);
      if (i > 0) expect(compareVersions(releases[i - 1].version, release.version), `${release.version} is out of order`).toBe(-1);
      expect(release.ids.length, `${release.version} lists no id`).toBeGreaterThan(0);
      expect(release.ids, `${release.version}: ids are not sorted or not distinct`).toEqual([...new Set(release.ids)].sort());
      for (const id of release.ids) expect(id, `${release.version}: id shape`).toMatch(ID_RE);
      if (release.npmIntegrity !== undefined) expect(release.npmIntegrity).toMatch(/^sha512-[A-Za-z0-9+/]+={0,2}$/);
    }
  });

  it('starts at 0.33.2 with the 374 ids of the published package, unchanged', () => {
    const first = releases[0];
    expect(first.version).toBe('0.33.2');
    expect(first.ids).toHaveLength(374);
    expect(first.npmIntegrity).toBe(
      'sha512-9DeR/g4pruOW1yzF/nlTIvpPEN1HTcIgSKf9cUHi2nXgSYfhmbH0McpJeFzZJFaXy1KEY34jVXltyhvc7WiiQQ==',
    );
    // The digest of the ids joined by newlines: a published list is not edited.
    expect(createHash('sha256').update(first.ids.join('\n')).digest('hex')).toBe(
      'b58b2351fc7bc5a0bf9aef6adbf9c186ec7debb10fa11b13c2bfb28db2503218',
    );
  });

  it('has an entry for every dated release heading of CHANGELOG.md from its first release on, and no other', () => {
    // The change that cuts a release writes the dated heading, and this fails
    // until that release's ids are recorded:
    //   npm run build && node scripts/record-check-ids.mjs
    const first = releases[0].version;
    const dated = datedReleases(readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf8'))
      .filter((version) => compareVersions(version, first) >= 0)
      .sort(compareVersions);
    expect(releases.map((r) => r.version)).toEqual(dated);
    expect(compareVersions(releases[releases.length - 1].version, packageVersion)).toBeLessThanOrEqual(0);
  });
});

describe('check-metadata --json and the recording script, from the build', () => {
  beforeAll(assertDistFresh);

  it('check-metadata --json lists the register as `retired`, and no retired id among `checks`', () => {
    const res = spawnSync(process.execPath, [CLI, 'check-metadata', '--json'], {
      encoding: 'utf-8',
      env: { ...process.env, NO_COLOR: '1' },
    });
    expect(res.status).toBe(0);
    const out = JSON.parse(res.stdout);
    expect(out.retired).toEqual(retired);
    for (const entry of retired) {
      expect(out.checks[entry.id], `${entry.id} is retired and listed as a check`).toBeUndefined();
    }
  });

  function record(fixture: string, ...args: string[]): { code: number | null; stdout: string; stderr: string } {
    const res = spawnSync(process.execPath, [SCRIPT, '--fixture', fixture, ...args], { encoding: 'utf-8', cwd: REPO_ROOT });
    return { code: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
  }

  it('the script records the build under its package.json version, between the releases around it', () => {
    const packageVersion: string = JSON.parse(readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')).version;
    const fixture = path.join(tempDir('hma-check-ids-'), 'list.json');

    // No list yet: one entry, the inventory of this tree.
    const created = record(fixture);
    expect(created.stderr).toBe('');
    expect(created.code).toBe(0);
    expect(created.stdout).toContain(`${packageVersion}: ${inventory.length} ids recorded in `);
    expect(JSON.parse(readFileSync(fixture, 'utf8')).releases).toEqual([{ version: packageVersion, ids: inventory }]);

    // The same build again changes nothing.
    const before = readFileSync(fixture, 'utf8');
    const again = record(fixture);
    expect(again.code).toBe(0);
    expect(again.stdout).toContain('already recorded');
    expect(readFileSync(fixture, 'utf8')).toBe(before);

    // Beside other releases, the entry lands in release order and theirs are kept.
    const earlier = { version: '0.0.1', npmIntegrity: 'sha512-AAAA', ids: ['OLD-001'] };
    const later = { version: '999.0.0', ids: ['NEW-001'] };
    writeFileSync(fixture, JSON.stringify({ about: 'kept', releases: [later, earlier] }));
    expect(record(fixture).code).toBe(0);
    const merged = JSON.parse(readFileSync(fixture, 'utf8'));
    expect(merged.about).toBe('kept');
    expect(merged.releases).toEqual([earlier, { version: packageVersion, ids: inventory }, later]);
  });

  it('the script leaves a release that already has other ids as it is, unless told to replace it', () => {
    const packageVersion: string = JSON.parse(readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')).version;
    const fixture = path.join(tempDir('hma-check-ids-'), 'list.json');
    const heldIds = [...inventory.slice(1), 'ZZZ-GONE-001'];
    const held = JSON.stringify({ about: 'kept', releases: [{ version: packageVersion, ids: heldIds }] });
    writeFileSync(fixture, held);

    const refused = record(fixture);
    expect(refused.code).toBe(1);
    expect(refused.stderr).toContain(`${packageVersion} already has an entry`);
    expect(refused.stderr).toContain('only in the entry: ZZZ-GONE-001');
    expect(refused.stderr).toContain(`only in the build: ${inventory[0]}`);
    expect(readFileSync(fixture, 'utf8')).toBe(held);

    const replaced = record(fixture, '--replace');
    expect(replaced.code).toBe(0);
    expect(JSON.parse(readFileSync(fixture, 'utf8')).releases).toEqual([{ version: packageVersion, ids: inventory }]);
  });

  it('the script refuses an unknown argument and a folder with no build, and writes nothing', () => {
    const dir = tempDir('hma-check-ids-');
    const fixture = path.join(dir, 'list.json');
    const unknown = record(fixture, '--version', '1.2.3');
    expect(unknown.code).toBe(2);
    expect(unknown.stderr).toContain('unknown argument: --version');
    const empty = record(fixture, '--from', dir);
    expect(empty.code).toBe(2);
    expect(empty.stderr).toContain('does not exist');
    const badIntegrity = record(fixture, '--integrity', 'abc');
    expect(badIntegrity.code).toBe(2);
    expect(existsSync(fixture)).toBe(false);
  });
});
