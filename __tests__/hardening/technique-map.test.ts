/**
 * Technique ids on scanner findings.
 *
 * `src/hardening/technique-map.ts` is generated from two files of the agent
 * threat matrix, vendored byte for byte under `vendor/agent-threat-matrix/`
 * at the commit `pin.json` names. These rows hold the three together:
 *
 *   - the vendored bytes are the pinned ones, and the module is what the
 *     generator writes from them;
 *   - every counted check id is listed by the vendored mapping or by the
 *     pending list, and the pending list holds nothing the mapping lists;
 *   - every technique id the mapping names is in the vendored id list;
 *   - a finding of a mapped check carries its technique id in the JSON, the
 *     SARIF and the ASFF output of `secure`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { enrichWithTaxonomy, getCountedCheckIds } from '../../src/hardening/taxonomy';
import type { SecurityFindingDraft } from '../../src/hardening/security-check';
import {
  MAPPED_CHECKS,
  NO_TECHNIQUE_CHECK_IDS,
  PENDING_CHECK_IDS,
  TECHNIQUE_IDS,
  TECHNIQUE_MAP_SOURCE,
  UNASSESSED_CHECK_IDS,
  getTechniqueIds,
  isListedInTechniqueMap,
  techniqueMapInfo,
} from '../../src/hardening/technique-map';

const ROOT = path.resolve(__dirname, '..', '..');
const VENDOR = path.join(ROOT, 'vendor', 'agent-threat-matrix');
const MAPPING_FILE = 'mappings/hackmyagent-checks.json';
const IDS_FILE = 'technique-ids.json';

interface Pin {
  repository: string;
  commit: string;
  files: Record<string, { sha256: string; bytes: number }>;
  pending: string[];
}

interface MappingEntry {
  status: 'mapped' | 'unassessed' | 'no-technique';
  techniqueId?: string;
}

const pin = JSON.parse(fs.readFileSync(path.join(VENDOR, 'pin.json'), 'utf8')) as Pin;
const mappingBytes = fs.readFileSync(path.join(VENDOR, MAPPING_FILE));
const idsBytes = fs.readFileSync(path.join(VENDOR, IDS_FILE));
const mapping = (JSON.parse(mappingBytes.toString('utf8')) as { checks: Record<string, MappingEntry> }).checks;
const idList = JSON.parse(idsBytes.toString('utf8')) as { version: string; ids: string[] };

const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');

/** The counted check ids that neither the mapping nor the pending list names. */
function notListed(counted: readonly string[], listed: (id: string) => boolean, pending: readonly string[]): string[] {
  return counted.filter((id) => !listed(id) && !pending.includes(id));
}

/** The technique ids the mapping names that the id list does not hold. */
function unknownTechniqueIds(
  mapped: ReadonlyArray<readonly [string, readonly string[]]>,
  ids: readonly string[],
): string[] {
  return mapped.flatMap(([checkId, techniqueIds]) =>
    techniqueIds.filter((id) => !ids.includes(id)).map((id) => `${checkId}: ${id}`),
  );
}

describe('technique map: the vendored files and the pin', () => {
  it('the vendored files are the bytes pin.json records', () => {
    expect(pin.commit).toMatch(/^[0-9a-f]{40}$/);
    expect(sha256(mappingBytes)).toBe(pin.files[MAPPING_FILE].sha256);
    expect(mappingBytes.length).toBe(pin.files[MAPPING_FILE].bytes);
    expect(sha256(idsBytes)).toBe(pin.files[IDS_FILE].sha256);
    expect(idsBytes.length).toBe(pin.files[IDS_FILE].bytes);
  });

  it('the module names the pinned commit, the matrix version and the sha256 of the vendored files', () => {
    expect(TECHNIQUE_MAP_SOURCE.repository).toBe(pin.repository);
    expect(TECHNIQUE_MAP_SOURCE.commit).toBe(pin.commit);
    expect(TECHNIQUE_MAP_SOURCE.matrixVersion).toBe(idList.version);
    expect(TECHNIQUE_MAP_SOURCE.mappingSha256).toBe(sha256(mappingBytes));
    expect(TECHNIQUE_MAP_SOURCE.techniqueIdsSha256).toBe(sha256(idsBytes));
  });

  it('the module on disk is what the generator writes from the vendored files', () => {
    const r = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'vendor-technique-map.mjs'), '--check'], {
      cwd: ROOT,
      encoding: 'utf8',
    });
    expect(r.status, `${r.stdout}${r.stderr}`).toBe(0);
  });

  it('the module holds every entry of the vendored mapping, under its status', () => {
    const byStatus = (status: MappingEntry['status']): string[] =>
      Object.keys(mapping).filter((id) => mapping[id].status === status).sort();
    expect(MAPPED_CHECKS.map(([id]) => id)).toEqual(byStatus('mapped'));
    expect([...UNASSESSED_CHECK_IDS]).toEqual(byStatus('unassessed'));
    expect([...NO_TECHNIQUE_CHECK_IDS]).toEqual(byStatus('no-technique'));
    for (const [checkId, techniqueIds] of MAPPED_CHECKS) {
      // The primary id first.
      expect(techniqueIds[0], checkId).toBe(mapping[checkId].techniqueId);
    }
    expect([...TECHNIQUE_IDS]).toEqual([...idList.ids].sort());
    expect([...PENDING_CHECK_IDS]).toEqual([...pin.pending].sort());
  });
});

describe('technique map: every counted check is accounted for', () => {
  it('every counted check id is in the vendored mapping or in the pending list', () => {
    expect(notListed(getCountedCheckIds(), isListedInTechniqueMap, PENDING_CHECK_IDS)).toEqual([]);
    // The same over the vendored file itself, not the module generated from it.
    expect(notListed(getCountedCheckIds(), (id) => Object.prototype.hasOwnProperty.call(mapping, id), pin.pending)).toEqual([]);
  });

  it('a counted check id in neither list is reported', () => {
    const planted = 'NOT-A-LISTED-CHECK-001';
    expect(isListedInTechniqueMap(planted)).toBe(false);
    expect(notListed([...getCountedCheckIds(), planted], isListedInTechniqueMap, PENDING_CHECK_IDS)).toEqual([planted]);
  });

  it('the pending list holds only counted check ids the vendored mapping does not list', () => {
    const counted = new Set(getCountedCheckIds());
    for (const id of PENDING_CHECK_IDS) {
      expect(counted.has(id), `${id} is pending and is not a counted check id`).toBe(true);
      expect(Object.prototype.hasOwnProperty.call(mapping, id), `${id} is pending and the mapping lists it`).toBe(false);
      expect(getTechniqueIds(id)).toEqual([]);
    }
  });

  it('every technique id in the mapping is in the vendored id list', () => {
    expect(unknownTechniqueIds(MAPPED_CHECKS, idList.ids)).toEqual([]);
    // The same over the vendored file itself.
    const fromFile = Object.entries(mapping)
      .filter(([, entry]) => entry.techniqueId !== undefined)
      .map(([checkId, entry]) => [checkId, [entry.techniqueId as string]] as const);
    expect(fromFile.length).toBe(MAPPED_CHECKS.length);
    expect(unknownTechniqueIds(fromFile, idList.ids)).toEqual([]);
  });

  it('a technique id the id list does not hold is reported', () => {
    expect(unknownTechniqueIds([...MAPPED_CHECKS, ['DEP-001', ['T-0000']]], idList.ids)).toEqual(['DEP-001: T-0000']);
  });

  it('a check without a technique gets an empty list, and each call returns its own array', () => {
    expect(getTechniqueIds('DEP-001')).toEqual(['T-9006']);
    expect(getTechniqueIds(UNASSESSED_CHECK_IDS[0])).toEqual([]);
    expect(getTechniqueIds(NO_TECHNIQUE_CHECK_IDS[0])).toEqual([]);
    expect(getTechniqueIds('NOT-A-LISTED-CHECK-001')).toEqual([]);
    expect(getTechniqueIds('constructor')).toEqual([]);
    const first = getTechniqueIds('DEP-001');
    first.push('T-0000');
    expect(getTechniqueIds('DEP-001')).toEqual(['T-9006']);
  });
});

describe('technique map: enrichWithTaxonomy', () => {
  const draft = (checkId: string, extra: Partial<SecurityFindingDraft> = {}): SecurityFindingDraft =>
    ({
      checkId,
      name: checkId,
      description: checkId,
      category: 'test',
      severity: 'medium',
      passed: false,
      message: checkId,
      fixable: false,
      ...extra,
    }) as SecurityFindingDraft;

  it('sets techniqueIds on every finding and leaves the other fields as they were', () => {
    const mapped = draft('DEP-001');
    const unmapped = draft(UNASSESSED_CHECK_IDS[0]);
    const inlineClass = draft('DEP-002', { attackClass: 'SET-AT-THE-EMISSION-SITE' });
    const before = [mapped, unmapped, inlineClass].map((f) => ({ ...f }));

    enrichWithTaxonomy([mapped, unmapped, inlineClass]);

    expect(mapped.techniqueIds).toEqual(['T-9006']);
    expect(unmapped.techniqueIds).toEqual([]);
    expect(inlineClass.techniqueIds).toEqual(['T-9006']);
    // An attack class set at the emission site still wins over the table.
    expect(inlineClass.attackClass).toBe('SET-AT-THE-EMISSION-SITE');
    [mapped, unmapped, inlineClass].forEach((f, i) => {
      for (const key of Object.keys(before[i]) as Array<keyof SecurityFindingDraft>) {
        expect(f[key], `${f.checkId}.${String(key)}`).toEqual(before[i][key]);
      }
      // Existing keys keep their order; the new key follows them.
      const keys = Object.keys(f).filter((k) => k !== 'attackClass' && k !== 'techniqueIds');
      expect(keys).toEqual(Object.keys(before[i]).filter((k) => k !== 'attackClass'));
      expect(Object.keys(f).indexOf('techniqueIds')).toBe(Object.keys(f).length - 1);
    });
  });
});

describe('technique map: a mapped finding in each output of secure', () => {
  // A package manifest with no lockfile: DEP-001, which the mapping gives T-9006.
  const CHECK = 'DEP-001';
  const TECHNIQUE = 'T-9006';
  let root: string;

  beforeAll(assertDistFreshIfPresent);

  beforeAll(() => {
    root = tempDir('hma-technique-map-');
    fs.mkdirSync(path.join(root, 'lib'));
    fs.writeFileSync(path.join(root, 'lib', 'index.js'), 'module.exports = () => 1;\n');
    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'technique-map-fixture', version: '1.0.0' }));
  });

  function run(args: string[]): { stdout: string; stderr: string; status: number | null } {
    const r = spawnSync(process.execPath, [CLI, ...args], {
      cwd: root,
      encoding: 'utf8',
      timeout: 240_000,
      maxBuffer: 64 * 1024 * 1024,
      env: {
        ...process.env,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        HOME: tempDir('hma-home-'),
      },
    });
    return { stdout: r.stdout ?? '', stderr: r.stderr ?? '', status: r.status };
  }

  const jsonOf = (s: string) => JSON.parse(s.slice(s.search(/[[{]/)));

  it('the fixture check is one the vendored mapping maps', () => {
    expect(mapping[CHECK]).toEqual({ status: 'mapped', techniqueId: TECHNIQUE });
  });

  it('--json: the finding carries techniqueIds, and the document names the mapping', () => {
    const r = run(['secure', '.', '--json']);
    const doc = jsonOf(r.stdout);
    const finding = (doc.findings as Array<{ checkId: string; passed: boolean; techniqueIds?: string[] }>).find(
      (f) => f.checkId === CHECK && !f.passed,
    );
    expect(finding, `no failed ${CHECK} finding; stderr: ${r.stderr}`).toBeDefined();
    expect(finding?.techniqueIds).toEqual([TECHNIQUE]);
    // Every finding carries the key: the ids of its check, or an empty list.
    for (const f of [...doc.findings, ...(doc.allFindings ?? [])] as Array<{ checkId: string; techniqueIds?: string[] }>) {
      expect(f.techniqueIds, f.checkId).toEqual(getTechniqueIds(f.checkId));
    }
    expect(doc.techniqueMap).toEqual(techniqueMapInfo());
    expect(doc.techniqueMap.matrixVersion).toBe(idList.version);
    expect(doc.techniqueMap.mappingSha256).toBe(sha256(mappingBytes));
    expect(doc.techniqueMap.commit).toBe(pin.commit);
    // The keys the document already had keep their order around the new one.
    const keys = Object.keys(doc).filter((k) => k !== 'techniqueMap');
    const known = ['hackmyagentVersion', 'timestamp', 'findings', 'score', 'verdict', 'exitCode', 'measured', 'counts', 'modelRuleDisagreement'];
    expect(keys.filter((k) => known.includes(k))).toEqual(known);
  });

  it('SARIF: the rule of the finding carries techniqueIds in its properties', () => {
    const doc = jsonOf(run(['secure', '.', '-f', 'sarif']).stdout);
    const rules = doc.runs[0].tool.driver.rules as Array<{
      id: string;
      properties: { 'security-severity': string; tags: string[]; techniqueIds?: string[] };
    }>;
    const rule = rules.find((r) => r.id === CHECK);
    expect(rule, `no ${CHECK} rule`).toBeDefined();
    expect(rule?.properties.techniqueIds).toEqual([TECHNIQUE]);
    for (const r of rules) {
      expect(r.properties.techniqueIds, r.id).toEqual(getTechniqueIds(r.id));
      expect(Object.keys(r.properties)).toEqual(['security-severity', 'tags', 'techniqueIds']);
      expect(r.properties.tags.slice(0, 2)).toEqual(['security', 'ai-agent']);
    }
  });

  it('ASFF: the finding carries opena2a/techniqueIds in ProductFields', () => {
    const findings = jsonOf(run(['secure', '.', '-f', 'asff']).stdout) as Array<{ ProductFields: Record<string, string> }>;
    const finding = findings.find((f) => f.ProductFields['opena2a/checkId'] === CHECK);
    expect(finding, `no ${CHECK} finding`).toBeDefined();
    expect(finding?.ProductFields['opena2a/techniqueIds']).toBe(TECHNIQUE);
    for (const f of findings) {
      const checkId = f.ProductFields['opena2a/checkId'];
      const expected = getTechniqueIds(checkId);
      // A ProductFields value is a non-empty string, so a check with no
      // technique has no such key.
      if (expected.length === 0) expect(Object.keys(f.ProductFields), checkId).not.toContain('opena2a/techniqueIds');
      else expect(f.ProductFields['opena2a/techniqueIds'], checkId).toBe(expected.join(','));
      expect(Object.keys(f.ProductFields).slice(0, 3)).toEqual(['opena2a/checkId', 'opena2a/scanner', 'opena2a/scannerVersion']);
    }
  });

  it('check-metadata --json: every check carries techniqueIds', () => {
    const doc = jsonOf(run(['check-metadata', '--json']).stdout);
    const checks = (Array.isArray(doc.checks) ? doc.checks : Object.values(doc.checks)) as Array<{
      checkId: string;
      techniqueIds?: string[];
    }>;
    expect(checks.length).toBe(getCountedCheckIds().length);
    for (const c of checks) expect(c.techniqueIds, c.checkId).toEqual(getTechniqueIds(c.checkId));
    expect(checks.find((c) => c.checkId === CHECK)?.techniqueIds).toEqual([TECHNIQUE]);
  });
});
