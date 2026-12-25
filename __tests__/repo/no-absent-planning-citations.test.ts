// CHANGELOG.md, the pending changelog fragments and the test tree cite only
// what a reader of this repository can open: an issue or pull request number,
// a file in the tree, or a plain statement of the point. Each expression below
// is one shape of citation to a planning document or a role that is not in the
// repository — a planning or review-round tag, a named or dated audit, a brief,
// a ledger kept elsewhere, a role's ruling or seat — and no walked file may
// carry one (#937).
//
// The test tree alone is held to two more shapes: a priority tag and an audit
// follow-up that names no audit. Released CHANGELOG.md entries still carry the
// tag, so that second walk reads `__tests__` only.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

const REPO_ROOT = path.join(__dirname, '..', '..');

// This file must quote the shapes it forbids, so the walk skips exactly it.
const SELF_PATH = '__tests__/repo/no-absent-planning-citations.test.ts';

// The roots walked. Every regular file under a directory root is read.
// `changelog` holds the part files a release moves the fragments into; it does
// not exist before the first release that writes them, and is walked from then on.
const RELEASE_PARTS = 'changelog';
const ROOTS: readonly string[] = [
  'CHANGELOG.md',
  'changelog.d',
  ...(fs.existsSync(path.join(REPO_ROOT, RELEASE_PARTS)) ? [RELEASE_PARTS] : []),
  '__tests__',
];

// Files the walk reads but does not hold to these shapes, each by exact path:
// byte-identical copies of an upstream gitleaks configuration, pinned by
// sha256 as scanner input, whose comments are the upstream author's.
const UPSTREAM_COPIES: readonly string[] = [
  '__tests__/fixtures/ast-cred-003-prose/P1.gitleaks.toml',
  '__tests__/fixtures/ast-cred-003-prose/P4.gitleaks.toml',
  '__tests__/fixtures/ast-cred-003-prose/P5-control.gitleaks.toml',
  '__tests__/fixtures/ast-cred-003-prose/P5.gitleaks.toml',
];

const SHAPES: ReadonlyArray<{ what: string; expression: RegExp; example: string }> = [
  { what: 'a planning tag', expression: /\bQGF-\d+/, example: "it('QGF-101.AC2 holds', () => {});" },
  { what: 'a registry unit tag', expression: /\bREG-\d+\b/, example: 'ships separately as REG-7' },
  { what: 'a review-round tag', expression: /\bR\d-\d+\b/, example: '// R3-1 — the fix survived' },
  { what: 'a dated audit', expression: /\baudit,? \d{4}-\d{2}-\d{2}\b/i, example: '(audit 2025-01-02)' },
  {
    what: 'a named audit',
    expression: /\b(?:new-user|advertised-command) audit\b/i,
    example: '(advertised-command audit, 2025-01-02)',
  },
  { what: 'an audit lane', expression: /\blane [A-Z]\b/, example: 'the same audit, lane C' },
  {
    what: 'a brief',
    expression: /\b(?:design|evidence|settlement|rework|own|its) brief\b/i,
    example: "the issue's own brief named it",
  },
  { what: 'a ledger kept elsewhere', expression: /\bcouncil ledger\b/i, example: 'a trigger in the council ledger' },
  { what: 'a rule set kept elsewhere', expression: /\bbinding (?:org )?rules?\b/i, example: 'two binding org rules' },
  { what: 'a role seat', expression: /\brelease seat\b/i, example: "cutting it is the release seat's job" },
  { what: "a role's ruling", expression: /\bchief ruling\b/i, example: 'the parts every chief ruling shares' },
  { what: "a role's shape", expression: /\bthe CA's\b/, example: "with the CA's literal shape" },
  { what: 'a numbered plan item', expression: /\(PR \d+, \d+/, example: 'without the fixes (PR 1, 2, A)' },
];

// Shapes only the test tree is held to.
const TEST_TREE_SHAPES: ReadonlyArray<{ what: string; expression: RegExp; example: string }> = [
  { what: 'a priority tag', expression: /\bP\d-\d+\b/, example: "describe('the gate (oracle P0-1)', () => {});" },
  {
    what: 'an unnamed audit follow-up',
    expression: /\baudit follow-up\b/i,
    example: '// the fix (audit follow-up to #220)',
  },
];

function hits(text: string, shapes: typeof SHAPES = SHAPES): string[] {
  const found: string[] = [];
  text.split('\n').forEach((line, index) => {
    for (const shape of shapes) {
      if (shape.expression.test(line)) found.push(`${index + 1}: ${shape.what}: ${line.trim()}`);
    }
  });
  return found;
}

// Every regular file under the roots, as repository-relative paths, sorted.
function walk(roots: readonly string[] = ROOTS): string[] {
  const files: string[] = [];
  const visit = (abs: string): void => {
    const stat = fs.statSync(abs);
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(abs).sort()) visit(path.join(abs, entry));
      return;
    }
    if (stat.isFile()) files.push(path.relative(REPO_ROOT, abs).split(path.sep).join('/'));
  };
  for (const root of roots) visit(path.join(REPO_ROOT, root));
  return files;
}

describe('CHANGELOG.md and the tests cite public issues, not planning documents outside the repository', () => {
  for (const shape of SHAPES) {
    it(`the expression for ${shape.what} matches its example`, () => {
      expect(hits(shape.example).map((h) => h.split(': ')[1])).toContain(shape.what);
    });
  }

  it('the expressions leave issue numbers, criteria and plain prose alone', () => {
    expect(
      hits(
        [
          "it('#773 AC1 the primary fixture', () => {});",
          '#438 CoverageLedger records inputs discovered but not read',
          'HMA-07.AC1 secure <dir> reports the same checkIds',
          'the follow-up unit (#772) can invert them',
          'the dependency audit advisories in the lockfile (#888)',
          'a certificate authority (CA) signs it',
          'the release cuts the release',
        ].join('\n'),
      ),
    ).toEqual([]);
  });

  it('the walk reads the changelog, the fragments and the test tree, and each upstream copy is still there', () => {
    const files = walk();
    expect(files).toContain('CHANGELOG.md');
    expect(files.some((f) => f.startsWith('changelog.d/'))).toBe(true);
    expect(files.some((f) => f.startsWith(`${RELEASE_PARTS}/`))).toBe(fs.existsSync(path.join(REPO_ROOT, RELEASE_PARTS)));
    expect(files).toContain(SELF_PATH);
    expect(files.some((f) => f.startsWith('__tests__/helpers/'))).toBe(true);
    for (const copy of UPSTREAM_COPIES) expect(files).toContain(copy);
  });

  it('no walked file cites a planning document or role tag that is not in the repository', () => {
    const problems: string[] = [];
    for (const rel of walk()) {
      if (rel === SELF_PATH || UPSTREAM_COPIES.includes(rel)) continue;
      const buf = fs.readFileSync(path.join(REPO_ROOT, rel));
      if (buf.subarray(0, 8000).includes(0)) continue;
      for (const hit of hits(buf.toString('utf8'))) problems.push(`${rel}:${hit}`);
    }
    expect(problems).toEqual([]);
  });

  it('no test file carries a priority tag or an unnamed audit follow-up', () => {
    for (const shape of TEST_TREE_SHAPES) {
      expect(hits(shape.example, TEST_TREE_SHAPES).map((h) => h.split(': ')[1])).toContain(shape.what);
    }
    expect(
      hits(
        [
          "describe('the single-file target (follow-up to #220)', () => {});",
          'the dependency audit advisories in the lockfile (#888)',
          '__tests__/fixtures/ast-cred-003-prose/P5-control.gitleaks.toml',
          'a P1 finding carried into the release record',
        ].join('\n'),
        TEST_TREE_SHAPES,
      ),
    ).toEqual([]);

    const files = walk(['__tests__']);
    expect(files).toContain(SELF_PATH);
    expect(files.length).toBeGreaterThan(1);
    const problems: string[] = [];
    for (const rel of files) {
      if (rel === SELF_PATH) continue;
      const text = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
      for (const hit of hits(text, TEST_TREE_SHAPES)) problems.push(`${rel}:${hit}`);
    }
    expect(problems).toEqual([]);
  });
});
