/**
 * `secure --harness`: every static check has exactly one place in the
 * harness view, and docs/harness-view.md is the page generated from that
 * table.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  HARNESS_PARTS,
  HARNESS_PLACEMENT,
  HARNESS_DOC_START,
  HARNESS_DOC_END,
  buildHarnessView,
  harnessViewMarkdown,
  renderHarnessBlock,
} from '../../src/hardening/harness-view';
import { getStaticCheckIds } from '../../src/hardening/taxonomy';

const ROOT = path.join(__dirname, '..', '..');
const SOURCE = fs.readFileSync(path.join(ROOT, 'src', 'hardening', 'harness-view.ts'), 'utf-8');
const PLACES = new Set<string>([...HARNESS_PARTS.map((p) => p.id), 'not-harness']);

/** The keys of HARNESS_PLACEMENT as written in the source, duplicates kept. */
function writtenKeys(): string[] {
  const start = SOURCE.indexOf('export const HARNESS_PLACEMENT');
  const end = SOURCE.indexOf('\n};', start);
  const body = SOURCE.slice(start, end);
  return [...body.matchAll(/^\s*'([^']+)':\s*'([a-z-]+)',/gm)].map((m) => m[1]);
}

describe('harness view placement', () => {
  it('places every static check, and nothing else', () => {
    const ids = getStaticCheckIds();
    expect(ids.length).toBeGreaterThan(0);
    const missing = ids.filter((id) => !Object.prototype.hasOwnProperty.call(HARNESS_PLACEMENT, id));
    const extra = Object.keys(HARNESS_PLACEMENT).filter((id) => !ids.includes(id));
    expect(missing, `static checks with no place: ${missing.join(', ')}`).toEqual([]);
    expect(extra, `placed ids that are not static checks: ${extra.join(', ')}`).toEqual([]);
  });

  it('places no check twice', () => {
    const keys = writtenKeys();
    expect(keys.length).toBe(Object.keys(HARNESS_PLACEMENT).length);
    const seen = new Set<string>();
    const twice = keys.filter((k) => (seen.has(k) ? true : (seen.add(k), false)));
    expect(twice, `checks placed twice: ${twice.join(', ')}`).toEqual([]);
  });

  it('places each check in one of the eight places', () => {
    const bad = Object.entries(HARNESS_PLACEMENT).filter(([, place]) => !PLACES.has(place));
    expect(bad).toEqual([]);
    expect(HARNESS_PARTS.map((p) => p.name)).toEqual([
      'Permissions and tool boundaries',
      'Instructions and context files',
      'Secrets and credentials',
      'Extensions',
      'Memory and sessions',
      'Network and outside calls',
      'The record',
    ]);
  });

  it('docs/harness-view.md holds the section generated from the table', () => {
    const doc = fs.readFileSync(path.join(ROOT, 'docs', 'harness-view.md'), 'utf-8');
    const start = doc.indexOf(HARNESS_DOC_START);
    const end = doc.indexOf(HARNESS_DOC_END);
    expect(start, 'docs/harness-view.md has no generated section').toBeGreaterThanOrEqual(0);
    expect(end).toBeGreaterThan(start);
    expect(doc.slice(start, end + HARNESS_DOC_END.length)).toBe(harnessViewMarkdown());
  });

  it('README and docs/commands.md lead to the page', () => {
    expect(fs.readFileSync(path.join(ROOT, 'README.md'), 'utf-8')).toContain('(docs/harness-view.md)');
    expect(fs.readFileSync(path.join(ROOT, 'docs', 'commands.md'), 'utf-8')).toContain('(harness-view.md)');
  });
});

describe('harness view of a run', () => {
  it('a part none of whose checks read a file is not examined, with the recorded reason, and has no clean line', () => {
    const view = buildHarnessView({
      findings: [],
      coverage: {
        executions: [
          { method: 'checkOpenclawSkills', prefixes: ['SKILL', 'HEARTBEAT', 'SCAN'], completed: true, filesRead: 0 },
          { method: 'checkCredentialExposure', prefixes: ['CRED'], completed: true, filesRead: 3 },
        ],
      },
    });
    const ext = view.parts.find((p) => p.id === 'extensions')!;
    expect(ext.ran).toBe(0);
    expect(ext.examined).toBe(false);
    expect(ext.notExaminedReason).toBe('these checks read no file of this kind in the target');
    const secrets = view.parts.find((p) => p.id === 'secrets')!;
    expect(secrets.ran).toBe(4); // CRED-001..004
    const line = renderHarnessBlock(view).find((l) => l.includes('Extensions'))!;
    expect(line).toContain('not examined: these checks read no file of this kind in the target');
    expect(line).not.toContain('no findings');
  });

  it("a check's own not-applicable record keeps it from counting and gives the reason", () => {
    const view = buildHarnessView({
      findings: [],
      records: [
        { checkId: 'CLAUDE-002', notApplicable: { reason: 'No .claude/settings.json in the scanned tree.' } },
      ],
      coverage: { executions: [] },
    });
    const perms = view.parts.find((p) => p.id === 'permissions')!;
    expect(perms.examined).toBe(false);
    expect(perms.notExaminedReason).toBe('No .claude/settings.json in the scanned tree.');
  });

  it('a skip the scan recorded is the reason given', () => {
    const view = buildHarnessView({
      findings: [],
      coverage: {
        executions: [
          { method: 'checkMemoryPoisoning', prefixes: ['MEM'], completed: false, filesRead: 0, skipReason: 'scan depth is `quick` — standard and deep checks did not run' },
        ],
      },
    });
    expect(view.parts.find((p) => p.id === 'memory')!.notExaminedReason)
      .toBe('scan depth is `quick` — standard and deep checks did not run');
  });

  it('findings land in the part of their check, and withheld ones are named there', () => {
    const view = buildHarnessView({
      findings: [
        { checkId: 'CLAUDE-003', severity: 'critical' },
        { checkId: 'CLAUDE-002', severity: 'high' },
        { checkId: 'SEM-PERM-001', severity: 'high' },
      ],
      suppressed: [{ checkId: 'CRED-001', severity: 'critical', count: 2 }],
      coverage: { executions: [] },
    });
    const perms = view.parts.find((p) => p.id === 'permissions')!;
    expect(perms.findings).toEqual({ critical: 1, high: 1 });
    expect(perms.ran).toBe(2);
    const secrets = view.parts.find((p) => p.id === 'secrets')!;
    expect(secrets.suppressed).toEqual({ critical: 2 });
    expect(view.findingsNotPlaced).toBe(1);
    expect(renderHarnessBlock(view).join('\n')).toContain('withheld from the list by --ignore or an .hmaignore check rule: 2 critical');
  });
});
