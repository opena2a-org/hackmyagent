/**
 * The mappings from this scanner's checks to the sections of an outside page.
 *
 * `mappings/<source id>/` holds a snapshot of the page's headings and the
 * mapping written against it; `scripts/section-mapping.ts` writes the counts,
 * the two derived lists and the page under `docs/`. These rows hold them
 * together for every source:
 *
 *   - a mapped check exists and is not retired, and the file an entry cites
 *     names the check;
 *   - a mapped section is in the snapshot, and every section of the snapshot
 *     is mapped or listed as asking nothing;
 *   - the derived lists and the page on disk are what the script writes, and a
 *     second run writes the same bytes;
 *   - the snapshot holds headings only.
 *
 * Nothing here uses the network. `--compare`, which reads the outside page
 * again, is run by hand; its comparison is tested on headings written here.
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import {
  compareHeadings,
  deriveFrom,
  headingsSha256,
  problemsOf,
  readHeadings,
  readSource,
  renderMapping,
  renderPage,
  renderedFiles,
  sourceIds,
  type Mapping,
  type Snapshot,
} from '../../scripts/section-mapping';

const ROOT = path.resolve(__dirname, '../..');
const MCP = 'mcp-security-best-practices';
const TOKEN_PASSTHROUGH = 'attacks-and-mitigations/token-passthrough';

/** A copy of the MCP source that a row can change. */
function copy(): { snapshot: Snapshot; mapping: Mapping } {
  return structuredClone(readSource(ROOT, MCP));
}

function run(root: string, ...args: string[]): { status: number | null; output: string } {
  const r = spawnSync(
    process.execPath,
    [path.join(ROOT, 'node_modules/tsx/dist/cli.mjs'), path.join(ROOT, 'scripts/section-mapping.ts'), '--root', root, ...args],
    { cwd: ROOT, encoding: 'utf8' },
  );
  return { status: r.status, output: `${r.stdout}${r.stderr}` };
}

/** A root holding a copy of `mappings/` and of the pages written from it. */
function scratchRoot(): string {
  const root = tempDir('hma-section-mapping-');
  fs.cpSync(path.join(ROOT, 'mappings'), path.join(root, 'mappings'), { recursive: true });
  for (const id of sourceIds(ROOT)) for (const { file, text } of renderedFiles(ROOT, id)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  return root;
}

it('the MCP security best practices page is one of the sources', () => {
  expect(sourceIds(ROOT)).toContain(MCP);
});

describe.each(sourceIds(ROOT))('mapping %s', (id) => {
  const { snapshot, mapping } = readSource(ROOT, id);

  it('holds only checks that exist and sections that are in the snapshot', () => {
    expect(problemsOf(snapshot, mapping, id)).toEqual([]);
  });

  it('the derived lists and the page on disk are what the script writes', () => {
    for (const { file, text } of renderedFiles(ROOT, id)) {
      expect(fs.readFileSync(path.join(ROOT, file), 'utf8'), `${file}: run npx tsx scripts/section-mapping.ts`).toBe(text);
    }
  });

  it('a second run writes the same bytes', () => {
    const first = renderMapping(snapshot, mapping);
    const again = JSON.parse(first) as Mapping;
    expect(renderMapping(snapshot, again)).toBe(first);
    expect(renderPage(snapshot, again)).toBe(renderPage(snapshot, mapping));
  });

  it('the snapshot names the commit it was read at and holds headings only', () => {
    expect(snapshot.source.commit).toMatch(/^[0-9a-f]{40}$/);
    expect(snapshot.source.pageSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(snapshot.source.readAt).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    for (const heading of snapshot.headings) {
      expect(Object.keys(heading).sort()).toEqual(['anchor', 'id', 'level', 'title']);
      expect(heading.title.length, heading.id).toBeLessThan(100);
    }
  });

  it('the page gives the snapshot date before the first table and claims detection only', () => {
    const page = renderPage(snapshot, mapping);
    expect(page.slice(0, page.indexOf('|'))).toContain(`read ${snapshot.source.readAt}`);
    expect(page).not.toMatch(/\bcompl(?:y|ies|iant|iance)\b|\bcertif|\bconform/i);
    for (const section of mapping.sections) for (const check of section.checks) {
      expect(check.why, `${section.id}: ${check.id}`).toMatch(/^Detects /);
    }
  });
});

describe('a mapping that does not hold is refused, by name', () => {
  const planted = (id: string): string[] => {
    const { snapshot, mapping } = copy();
    const section = mapping.sections.find((s) => s.id === TOKEN_PASSTHROUGH)!;
    section.checks[0].id = id;
    return problemsOf(snapshot, mapping);
  };

  it('a check id that does not exist', () => {
    expect(planted('MCP-999')).toContain(`section ${TOKEN_PASSTHROUGH}: check MCP-999 does not exist`);
  });

  it('a retired check id', () => {
    expect(planted('CODEINJ-001')).toContain(
      `section ${TOKEN_PASSTHROUGH}: check CODEINJ-001 is retired; NEMO-005 is the check that remains`,
    );
  });

  it('an id no scan reports', () => {
    expect(planted('FAKETOOL-001')).toContain(`section ${TOKEN_PASSTHROUGH}: check FAKETOOL-001 is not one a scan reports`);
  });

  it('a cited file that does not name the check, and an unknown relation', () => {
    const { snapshot, mapping } = copy();
    const [check] = mapping.sections.find((s) => s.id === TOKEN_PASSTHROUGH)!.checks;
    check.shownBy = 'LICENSE';
    check.relation = 'satisfies' as typeof check.relation;
    const problems = problemsOf(snapshot, mapping).join('\n');
    expect(problems).toContain(`LICENSE does not name check ${check.id}`);
    expect(problems).toContain('the relation "satisfies"');
  });

  it('a heading renamed in the snapshot', () => {
    const { snapshot, mapping } = copy();
    snapshot.headings.find((h) => h.id === TOKEN_PASSTHROUGH)!.title = 'Token Forwarding';
    const problems = problemsOf(snapshot, mapping);
    expect(problems.some((p) => p.startsWith("the snapshot's headings hash to"))).toBe(true);
    expect(problems).toContain(`section ${TOKEN_PASSTHROUGH} is titled "Token Forwarding" in the snapshot, not "Token Passthrough"`);
  });

  it('a section that left the snapshot and one that came, with the hashes written again', () => {
    const { snapshot, mapping } = copy();
    snapshot.headings = readHeadings(
      snapshot.headings.map((h) => `${'#'.repeat(h.level)} ${h.id === TOKEN_PASSTHROUGH ? 'Token Forwarding' : h.title}`).join('\n'),
    );
    snapshot.headingsSha256 = headingsSha256(snapshot.headings);
    mapping.headingsSha256 = snapshot.headingsSha256;
    expect(problemsOf(snapshot, mapping)).toEqual([
      `section ${TOKEN_PASSTHROUGH} is not in the snapshot`,
      'section attacks-and-mitigations/token-forwarding is in the snapshot and not in the mapping',
    ]);
  });

  it('--check exits 1 on a renamed heading, on an unknown check and on a changed derived list', () => {
    const root = scratchRoot();
    const file = (name: string): string => path.join(root, 'mappings', MCP, name);
    const change = (name: string, from: string, to: string): string => {
      const before = fs.readFileSync(file(name), 'utf8');
      expect(before).toContain(from);
      fs.writeFileSync(file(name), before.replace(from, to));
      return before;
    };
    expect(run(root, '--check').status).toBe(0);

    const snapshot = change('snapshot.json', '"title": "Token Passthrough"', '"title": "Token Forwarding"');
    const renamed = run(root, '--check');
    expect(renamed.status, renamed.output).toBe(1);
    expect(renamed.output).toContain('is titled "Token Forwarding" in the snapshot');
    fs.writeFileSync(file('snapshot.json'), snapshot);

    const mapping = change('mapping.json', '"id": "AST-CRED-002"', '"id": "MCP-999"');
    const unknown = run(root, '--check');
    expect(unknown.status, unknown.output).toBe(1);
    expect(unknown.output).toContain('check MCP-999 does not exist');
    fs.writeFileSync(file('mapping.json'), mapping);

    change('mapping.json', '"sectionsNoCheckCovers": 1', '"sectionsNoCheckCovers": 2');
    const stale = run(root, '--check');
    expect(stale.status, stale.output).toBe(1);
    expect(stale.output).toContain(`mappings/${MCP}/mapping.json is not what this script writes`);
  });
});

describe('the derived lists', () => {
  it('a section with related checks only is one no check covers', () => {
    const { snapshot, mapping } = copy();
    const section = mapping.sections.find((s) => s.id === TOKEN_PASSTHROUGH)!;
    const listed = (): boolean => deriveFrom(snapshot, mapping).sectionsNoCheckCovers.some((s) => s.id === section.id);
    section.checks.forEach((c) => (c.relation = 'related'));
    expect(listed()).toBe(true);
    section.checks[0].relation = 'covers in part';
    expect(listed()).toBe(false);
  });

  it('a check that leaves the mapping comes back in the list of unmapped subject checks', () => {
    const { snapshot, mapping } = copy();
    const unmapped = (): string[] => deriveFrom(snapshot, mapping).subjectChecksInNoSection.map((c) => c.id);
    expect(unmapped()).not.toContain('MCP-005');
    for (const section of mapping.sections) section.checks = section.checks.filter((c) => c.id !== 'MCP-005');
    expect(unmapped()).toContain('MCP-005');
  });

  it('a second source is written beside the first, from its own directory', () => {
    const root = scratchRoot();
    const dir = path.join(root, 'mappings', 'other-page');
    fs.mkdirSync(dir);
    const { snapshot, mapping } = copy();
    snapshot.source = { ...snapshot.source, id: 'other-page', title: 'Other Page' };
    snapshot.headings = readHeadings('## Limits\n### Timeouts\n');
    snapshot.headingsSha256 = headingsSha256(snapshot.headings);
    const other: Mapping = {
      ...mapping,
      source: 'other-page',
      headingsSha256: snapshot.headingsSha256,
      sections: [{ id: 'limits/timeouts', title: 'Timeouts', checks: [] }],
      asksNothing: [{ id: 'limits', reason: 'it is a parent.' }],
    };
    fs.writeFileSync(path.join(dir, 'snapshot.json'), JSON.stringify(snapshot));
    fs.writeFileSync(path.join(dir, 'mapping.json'), JSON.stringify(other));
    const written = run(root, '--source', 'other-page');
    expect(written.status, written.output).toBe(0);
    expect(fs.readFileSync(path.join(root, 'docs/other-page.md'), 'utf8')).toContain('# Other Page: which checks detect what');
    const both = run(root, '--check');
    expect(both.status, both.output).toBe(0);
  });
});

describe('reading and comparing headings', () => {
  const PAGE = [
    '---',
    'title: A page',
    '# not a heading',
    '---',
    '## Attacks',
    '### Token Passthrough (old)',
    '#### Mitigation',
    '```bash',
    '# a comment in code',
    '```',
    '### `State` Handles',
    '#### Mitigation',
    '### Scopes',
  ].join('\n');

  it('skips front matter and fenced code, and tells repeated titles apart', () => {
    expect(readHeadings(PAGE).map((h) => h.id)).toEqual([
      'attacks',
      'attacks/token-passthrough-old',
      'attacks/token-passthrough-old/mitigation',
      'attacks/state-handles',
      'attacks/state-handles/mitigation',
      'attacks/scopes',
    ]);
  });

  it('an unchanged page has no changes', () => {
    expect(compareHeadings(readHeadings(PAGE), readHeadings(PAGE))).toEqual({ added: [], removed: [], renamed: [] });
  });

  it('names what was renamed, added and removed', () => {
    const now = PAGE.replace('### `State` Handles', '### Session Handles').replace('### Scopes', '### Scopes\n### Mix-Up');
    expect(compareHeadings(readHeadings(PAGE), readHeadings(now))).toEqual({
      added: ['attacks/mix-up'],
      removed: [],
      renamed: [{ from: 'attacks/state-handles', to: 'attacks/session-handles' }],
    });
    const cut = PAGE.replace('### Scopes', '');
    expect(compareHeadings(readHeadings(PAGE), readHeadings(cut)).removed).toEqual(['attacks/scopes']);
  });

  it('a section that left with its sub-sections is reported with them', () => {
    const cut = PAGE.replace('### `State` Handles\n#### Mitigation\n', '');
    expect(compareHeadings(readHeadings(PAGE), readHeadings(cut))).toEqual({
      added: [],
      removed: ['attacks/state-handles', 'attacks/state-handles/mitigation'],
      renamed: [],
    });
  });
});
